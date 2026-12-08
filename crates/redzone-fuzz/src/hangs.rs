use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FuzzError;

pub const DEFAULT_HANG_TIMEOUT_MS: u64 = 2000;

pub const DEFAULT_MAX_HANGS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HangInput {
    pub path: String,

    pub size: usize,

    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HangGroup {
    pub top_frame: String,

    pub input_count: usize,

    pub inputs: Vec<HangInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HangOutcome {
    timed_out: bool,
}

pub fn hang_files(findings: &Path, max_hangs: usize) -> Result<Vec<PathBuf>, FuzzError> {
    let entries = fs::read_dir(findings)
        .map_err(|source| FuzzError::io("read findings directory", findings, source))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|source| FuzzError::io("read findings entry", findings, source))?;
        if !entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect findings entry", entry.path(), source))?
            .is_dir()
        {
            continue;
        }
        let hangs = entry.path().join("hangs");
        if !hangs.is_dir() {
            continue;
        }
        let hang_entries = fs::read_dir(&hangs)
            .map_err(|source| FuzzError::io("read hangs directory", &hangs, source))?;
        for hang in hang_entries {
            let hang = hang.map_err(|source| FuzzError::io("read hang entry", &hangs, source))?;
            if !hang
                .file_type()
                .map_err(|source| FuzzError::io("inspect hang entry", hang.path(), source))?
                .is_file()
            {
                continue;
            }
            if hang.file_name() == "README.txt" {
                continue;
            }
            files.push(hang.path());
        }
    }
    files.sort();
    files.truncate(max_hangs);
    Ok(files)
}

pub fn triage_hangs(
    findings: &Path,
    target: &Path,
    target_args: &[String],
    timeout_ms: u64,
    max_hangs: usize,
) -> Result<Vec<HangGroup>, FuzzError> {
    let files = hang_files(findings, max_hangs)?;
    let mut groups: BTreeMap<String, Vec<HangInput>> = BTreeMap::new();
    for input in files {
        let outcome = run_hang_target(target, &input, target_args, timeout_ms)?;
        if !outcome.timed_out {
            continue;
        }
        let frame = if gdb_available() {
            symbolize_hang(target, &input, target_args)?
        } else {
            None
        };
        let bytes =
            fs::read(&input).map_err(|source| FuzzError::io("read hang input", &input, source))?;
        let entry = HangInput {
            path: input.display().to_string(),
            size: bytes.len(),
            sha256: sha256_hex(&bytes),
        };
        groups
            .entry(frame.unwrap_or_else(|| "unsymbolized-hang".to_owned()))
            .or_default()
            .push(entry);
    }
    Ok(groups
        .into_iter()
        .map(|(top_frame, inputs)| HangGroup {
            top_frame,
            input_count: inputs.len(),
            inputs,
        })
        .collect())
}

fn run_hang_target(
    target: &Path,
    input: &Path,
    template: &[String],
    timeout_ms: u64,
) -> Result<HangOutcome, FuzzError> {
    let args = expand_target_args(template, input);
    let mut child = Command::new(target)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| FuzzError::ToolFailed {
            tool: "target",
            reason: format!("could not start `{}`: {source}", target.display()),
        })?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(HangOutcome { timed_out: false }),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(HangOutcome { timed_out: true });
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(source) => {
                return Err(FuzzError::ToolFailed {
                    tool: "target",
                    reason: format!("could not wait for `{}`: {source}", target.display()),
                });
            }
        }
    }
}

fn expand_target_args(template: &[String], input: &Path) -> Vec<String> {
    if template.is_empty() {
        return vec![input.display().to_string()];
    }
    let mut replaced = false;
    let mut args = Vec::with_capacity(template.len() + 1);
    for argument in template {
        if argument == "@@" {
            args.push(input.display().to_string());
            replaced = true;
        } else {
            args.push(argument.clone());
        }
    }
    if !replaced {
        args.push(input.display().to_string());
    }
    args
}

fn gdb_available() -> bool {
    Command::new("gdb")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn symbolize_hang(
    target: &Path,
    input: &Path,
    template: &[String],
) -> Result<Option<String>, FuzzError> {
    if !Command::new("timeout")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        return Ok(None);
    }
    let directory = tempfile::tempdir()
        .map_err(|source| FuzzError::io("create hang gdb directory", input, source))?;
    let script = directory.path().join("hang-gdb.cmd");
    fs::write(
        &script,
        "set pagination off\nset confirm off\nset print pretty off\nrun\nbt 5\nquit\n",
    )
    .map_err(|source| FuzzError::io("write hang gdb script", &script, source))?;
    let args = expand_target_args(template, input);
    let output = Command::new("timeout")
        .args(["-s", "INT", "1.5", "gdb", "-batch", "-nx", "-x"])
        .arg(&script)
        .arg("--args")
        .arg(target)
        .args(args)
        .output()
        .map_err(|source| FuzzError::ToolFailed {
            tool: "gdb",
            reason: format!("could not run hang probe: {source}"),
        })?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(parse_top_frame(&combined))
}

fn parse_top_frame(output: &str) -> Option<String> {
    let line = output
        .lines()
        .find(|line| line.trim_start().starts_with("#0"))?;
    let line = line.trim_start().trim_start_matches("#0").trim();
    let after_address = line
        .split_once(" in ")
        .map_or(line, |(_, rest)| rest)
        .trim();
    if after_address.starts_with("??") || after_address.is_empty() {
        return None;
    }
    if let Some((function, location)) = after_address.split_once(" at ") {
        let function = function.split(" (").next().unwrap_or(function).trim();
        let location = location.split_whitespace().next().unwrap_or("").trim();
        if function.is_empty() || location.is_empty() {
            return None;
        }
        Some(format!("{function} | {location}"))
    } else {
        let function = after_address
            .split(" (")
            .next()
            .unwrap_or(after_address)
            .trim();
        (!function.is_empty()).then(|| function.to_owned())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn collects_hang_files_deterministically_and_skips_readme() {
        let root = tempfile::tempdir().unwrap();
        let hangs = root.path().join("default").join("hangs");
        fs::create_dir_all(&hangs).unwrap();
        fs::write(hangs.join("README.txt"), "readme").unwrap();
        fs::write(hangs.join("b"), "bb").unwrap();
        fs::write(hangs.join("a"), "a").unwrap();
        let files = hang_files(root.path(), 32).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files[0].ends_with("a"));
        assert!(files[1].ends_with("b"));
        assert_eq!(hang_files(root.path(), 1).unwrap().len(), 1);
    }

    #[test]
    fn target_args_expand_the_placeholder() {
        let args = expand_target_args(
            &["--file".to_owned(), "@@".to_owned()],
            Path::new("/tmp/poc"),
        );
        assert_eq!(args, vec!["--file", "/tmp/poc"]);
        let appended = expand_target_args(&["--quiet".to_owned()], Path::new("/tmp/poc"));
        assert_eq!(appended, vec!["--quiet", "/tmp/poc"]);
    }

    #[test]
    fn a_hanging_target_is_grouped() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("hang.sh");
        fs::write(&target, "#!/bin/sh\nsleep 5\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let hangs = root.path().join("default").join("hangs");
        fs::create_dir_all(&hangs).unwrap();
        fs::write(hangs.join("id:000000"), b"hang").unwrap();
        let groups = triage_hangs(root.path(), &target, &[], 150, 8).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].input_count, 1);
        assert_eq!(groups[0].inputs[0].size, 4);
        assert_eq!(groups[0].inputs[0].sha256.len(), 64);
    }

    #[test]
    fn non_hanging_inputs_are_not_grouped() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("ok.sh");
        fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let hangs = root.path().join("default").join("hangs");
        fs::create_dir_all(&hangs).unwrap();
        fs::write(hangs.join("id:000000"), b"ok").unwrap();
        assert!(
            triage_hangs(root.path(), &target, &[], 150, 8)
                .unwrap()
                .is_empty()
        );
    }
}
