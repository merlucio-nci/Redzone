use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::error::FuzzError;
use crate::runner::{HarvestedCrash, ReplayOptions, replay_input};

#[derive(Debug, Clone)]
pub struct TminOptions {
    pub tool: PathBuf,

    pub target: PathBuf,

    pub input: PathBuf,

    pub output: PathBuf,

    pub target_args: Vec<OsString>,

    pub env: Vec<(String, String)>,
}

impl TminOptions {
    #[must_use]
    pub fn new(
        target: impl Into<PathBuf>,
        input: impl Into<PathBuf>,
        output: impl Into<PathBuf>,
    ) -> Self {
        Self {
            tool: PathBuf::from("afl-tmin"),
            target: target.into(),
            input: input.into(),
            output: output.into(),
            target_args: Vec::new(),
            env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TminOutcome {
    pub input_size: u64,

    pub output_size: u64,

    pub output: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimizeVerification {
    pub outcome: TminOutcome,

    pub original_hash: String,

    pub minimized_hash: String,

    pub original: HarvestedCrash,

    pub minimized: HarvestedCrash,
}

pub fn minimize_input(options: &TminOptions) -> Result<TminOutcome, FuzzError> {
    if !options.input.is_file() {
        return Err(FuzzError::InvalidOptions {
            reason: format!("input `{}` is not a file", options.input.display()),
        });
    }
    if !options.target.is_file() {
        return Err(FuzzError::InvalidOptions {
            reason: format!("target `{}` is not a file", options.target.display()),
        });
    }
    if options.output.exists() {
        return Err(FuzzError::InvalidOptions {
            reason: format!(
                "output `{}` already exists; choose a new path",
                options.output.display()
            ),
        });
    }
    if let Some(parent) = options.output.parent()
        && !parent.is_dir()
    {
        return Err(FuzzError::InvalidOptions {
            reason: format!(
                "output parent directory `{}` does not exist",
                parent.display()
            ),
        });
    }

    let input_size = fs::metadata(&options.input)
        .map_err(|source| FuzzError::io("read input metadata", &options.input, source))?
        .len();
    let result = Command::new(&options.tool)
        .args(build_arguments(options))
        .envs(
            crate::with_afl_env(&options.env)
                .iter()
                .map(|(key, value)| (key, value)),
        )
        .output()
        .map_err(|source| FuzzError::ToolFailed {
            tool: "afl-tmin",
            reason: format!("could not start: {source}"),
        })?;
    if !result.status.success() {
        return Err(FuzzError::ToolFailed {
            tool: "afl-tmin",
            reason: format!(
                "exited with {}: stdout={} stderr={}",
                result.status,
                String::from_utf8_lossy(&result.stdout).trim(),
                String::from_utf8_lossy(&result.stderr).trim()
            ),
        });
    }
    if !options.output.is_file() {
        return Err(FuzzError::ToolFailed {
            tool: "afl-tmin",
            reason: format!("did not create output file `{}`", options.output.display()),
        });
    }
    let output_size = fs::metadata(&options.output)
        .map_err(|source| FuzzError::io("read minimized metadata", &options.output, source))?
        .len();

    Ok(TminOutcome {
        input_size,
        output_size,
        output: options.output.clone(),
    })
}

pub fn minimize_and_verify(
    options: &TminOptions,
    replay: &ReplayOptions,
) -> Result<MinimizeVerification, FuzzError> {
    let original = replay_input(&options.input, replay)?;
    let original_hash = original
        .stack_hash
        .clone()
        .ok_or_else(|| FuzzError::StackHashMissing {
            path: options.input.clone(),
        })?;

    let outcome = minimize_input(options)?;
    let minimized = replay_input(&options.output, replay)?;
    let minimized_hash =
        minimized
            .stack_hash
            .clone()
            .ok_or_else(|| FuzzError::StackHashMissing {
                path: options.output.clone(),
            })?;

    if original_hash != minimized_hash {
        return Err(FuzzError::StackHashChanged {
            original: Some(original_hash),
            minimized: Some(minimized_hash),
        });
    }

    Ok(MinimizeVerification {
        outcome,
        original_hash,
        minimized_hash,
        original,
        minimized,
    })
}

fn build_arguments(options: &TminOptions) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-i"),
        options.input.as_os_str().to_owned(),
        OsString::from("-o"),
        options.output.as_os_str().to_owned(),
        OsString::from("-m"),
        OsString::from("none"),
        OsString::from("-t"),
        OsString::from("5000"),
        OsString::from("--"),
        options.target.as_os_str().to_owned(),
    ];
    args.extend(options.target_args.iter().cloned());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, TminOptions) {
        let workspace = tempfile::tempdir().unwrap();
        let target = workspace.path().join("target");
        fs::write(&target, b"#!/bin/sh\nexit 0\n").unwrap();
        let input = workspace.path().join("input");
        fs::write(&input, b"seed").unwrap();
        let output = workspace.path().join("minimized");
        (workspace, TminOptions::new(&target, &input, &output))
    }

    #[test]
    fn command_uses_tmin_flags_and_target_arguments() {
        let (_workspace, mut options) = setup();
        options.target_args = vec![OsString::from("--flag")];
        let args: Vec<String> = build_arguments(&options)
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "-i");
        assert_eq!(args[2], "-o");
        assert_eq!(args[4], "-m");
        assert_eq!(args[5], "none");
        assert_eq!(args[6], "-t");
        assert_eq!(args[7], "5000");
        assert_eq!(args[8], "--");
        assert!(args.contains(&"--flag".to_owned()));
    }

    #[test]
    fn existing_output_is_rejected() {
        let (_workspace, options) = setup();
        fs::write(&options.output, b"existing").unwrap();
        let error = minimize_input(&options).unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
    }

    #[test]
    fn missing_input_is_rejected() {
        let (_workspace, mut options) = setup();
        options.input = PathBuf::from("/nonexistent/redzone-input");
        let error = minimize_input(&options).unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn fake_tmin_copies_input_to_output() {
        use std::os::unix::fs::PermissionsExt;

        let workspace = tempfile::tempdir().unwrap();
        let tool = workspace.path().join("fake-tmin");
        fs::write(
            &tool,
            r#"#!/bin/sh
set -eu
input=
output=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) input=$2; shift 2 ;;
        -o) output=$2; shift 2 ;;
        *) shift ;;
    esac
done
cp "$input" "$output"
"#,
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let target = workspace.path().join("target");
        fs::write(&target, b"#!/bin/sh\nexit 0\n").unwrap();
        let input = workspace.path().join("input");
        fs::write(&input, b"0123456789").unwrap();
        let output = workspace.path().join("output");
        let options = TminOptions {
            tool,
            target,
            input,
            output: output.clone(),
            target_args: Vec::new(),
            env: Vec::new(),
        };

        let mut outcome = None;
        for attempt in 0..5 {
            match minimize_input(&options) {
                Ok(value) => {
                    outcome = Some(value);
                    break;
                }
                Err(error) if error.to_string().contains("Text file busy") && attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(error) => panic!("unexpected minimize failure: {error}"),
            }
        }
        let outcome = outcome.unwrap();
        assert_eq!(outcome.input_size, 10);
        assert_eq!(outcome.output_size, 10);
        assert_eq!(fs::read(output).unwrap(), b"0123456789");
    }

    #[cfg(unix)]
    #[test]
    fn minimize_and_verify_preserves_hash_on_a_real_target() {
        use std::process::Command;

        if !tool_available("afl-clang-fast") || !tool_available("afl-tmin") {
            eprintln!("skipping real tmin test: AFL++ compiler/tmin are not available");
            return;
        }
        let Some(symbolizer) = symbolizer_path() else {
            eprintln!("skipping real tmin test: llvm-symbolizer is not available");
            return;
        };

        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("target.c");
        fs::write(
            &source,
            r#"
#include <stdio.h>

__attribute__((noinline)) void crash(void) {
    volatile int *p = (volatile int *)0x1234;
    *p = 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    FILE *file = fopen(argv[1], "rb");
    if (file == NULL) {
        return 2;
    }
    int first = fgetc(file);
    fclose(file);
    if (first == 'X') {
        crash();
    }
    return 0;
}
"#,
        )
        .unwrap();
        let target = workspace.path().join("target");
        let compile = Command::new("afl-clang-fast")
            .args(["-g", "-O1", "-fno-omit-frame-pointer", "-fsanitize=address"])
            .arg(&source)
            .arg("-o")
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "afl-clang-fast failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let input = workspace.path().join("input");
        fs::write(&input, b"X").unwrap();
        let output = workspace.path().join("minimized");
        let mut options = TminOptions::new(&target, &input, &output);
        options.target_args = vec![OsString::from("@@")];
        options.env = afl_env();

        let mut replay = ReplayOptions::new(&target);
        replay
            .env
            .push(("ASAN_SYMBOLIZER_PATH".to_owned(), symbolizer));

        let verification = minimize_and_verify(&options, &replay).unwrap();
        assert_eq!(verification.original_hash, verification.minimized_hash);
        assert!(verification.outcome.output_size > 0);
        assert!(output.is_file());
    }

    fn tool_available(tool: &str) -> bool {
        std::process::Command::new(tool).arg("-h").output().is_ok()
    }

    fn symbolizer_path() -> Option<String> {
        [
            "/usr/bin/llvm-symbolizer-19",
            "/usr/local/bin/llvm-symbolizer",
        ]
        .iter()
        .find(|path| std::path::Path::new(path).is_file())
        .map(|path| (*path).to_owned())
    }

    fn afl_env() -> Vec<(String, String)> {
        vec![
            ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
            ("AFL_NO_AFFINITY".to_owned(), "1".to_owned()),
            (
                "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
                "1".to_owned(),
            ),
            ("AFL_NO_UI".to_owned(), "1".to_owned()),
        ]
    }

    #[test]
    fn output_parent_must_exist() {
        let (_workspace, mut options) = setup();
        options.output = PathBuf::from("/nonexistent/redzone-minimized");
        let error = minimize_input(&options).unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
    }
}
