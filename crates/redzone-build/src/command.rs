use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::BuildError;

const MAX_LOG_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct CommandSpec {
    pub step: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub log: PathBuf,
}

pub(crate) fn run(spec: &CommandSpec) -> Result<(), BuildError> {
    if let Some(parent) = spec.log.parent() {
        fs::create_dir_all(parent)
            .map_err(|source| BuildError::io("create build log directory", parent, source))?;
    }
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .envs(spec.env.iter().map(|(key, value)| (key, value)));
    let output = command.output().map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            BuildError::ToolMissing {
                tool: spec.program.clone(),
            }
        } else {
            BuildError::io("execute build command", &spec.cwd, source)
        }
    })?;

    let mut log = String::new();
    let _ = writeln!(log, "step: {}", spec.step);
    let _ = writeln!(log, "cwd: {}", spec.cwd.display());
    let _ = writeln!(log, "command: {} {}", spec.program, spec.args.join(" "));
    for (key, value) in &spec.env {
        let _ = writeln!(log, "env: {key}={value}");
    }
    let _ = writeln!(log, "status: {}", output.status);
    log.push_str("\n--- stdout ---\n");
    log.push_str(&String::from_utf8_lossy(&output.stdout));
    log.push_str("\n--- stderr ---\n");
    log.push_str(&String::from_utf8_lossy(&output.stderr));
    write_capped(&spec.log, &log)?;

    if !output.status.success() {
        return Err(BuildError::CommandFailed {
            step: spec.step.clone(),
            status: output.status.to_string(),
            log: spec.log.clone(),
        });
    }
    Ok(())
}

pub(crate) fn ensure_tool(tool: &'static str) -> Result<(), BuildError> {
    match Command::new(tool).arg("--version").output() {
        Ok(_) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            Err(BuildError::ToolMissing {
                tool: tool.to_owned(),
            })
        }
        Err(source) => Err(BuildError::io("execute tool", tool, source)),
    }
}

pub(crate) fn log_path(work_dir: &Path, pass: &str, step: &str) -> PathBuf {
    work_dir.join("logs").join(format!("{pass}-{step}.log"))
}

pub(crate) fn prepare_build_dir(work_dir: &Path, name: &str) -> Result<PathBuf, BuildError> {
    let path = work_dir.join(name);
    if path.exists() {
        fs::remove_dir_all(&path)
            .map_err(|source| BuildError::io("remove stale build directory", &path, source))?;
    }
    fs::create_dir_all(&path)
        .map_err(|source| BuildError::io("create build directory", &path, source))?;
    Ok(path)
}

fn write_capped(path: &Path, contents: &str) -> Result<(), BuildError> {
    let bytes = contents.as_bytes();
    let capped = if bytes.len() > MAX_LOG_BYTES {
        &bytes[..MAX_LOG_BYTES]
    } else {
        bytes
    };
    fs::write(path, capped).map_err(|source| BuildError::io("write build log", path, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_path_is_namespaced_by_pass() {
        let work = Path::new("/tmp/work");
        assert_eq!(
            log_path(work, "asan", "configure"),
            Path::new("/tmp/work/logs/asan-configure.log")
        );
    }

    #[test]
    fn missing_tool_is_actionable() {
        let error = ensure_tool("redzone-definitely-missing-tool").unwrap_err();
        assert!(matches!(error, BuildError::ToolMissing { .. }));
    }
}
