use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::FuzzError;

#[derive(Debug, Clone)]
pub struct CminOptions {
    pub tool: PathBuf,

    pub target: PathBuf,

    pub input: PathBuf,

    pub output: PathBuf,

    pub target_args: Vec<OsString>,

    pub env: Vec<(String, String)>,
}

impl CminOptions {
    #[must_use]
    pub fn new(
        target: impl Into<PathBuf>,
        input: impl Into<PathBuf>,
        output: impl Into<PathBuf>,
    ) -> Self {
        Self {
            tool: PathBuf::from("afl-cmin"),
            target: target.into(),
            input: input.into(),
            output: output.into(),
            target_args: Vec::new(),
            env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CminOutcome {
    pub input_count: usize,

    pub output_count: usize,

    pub output: PathBuf,
}

pub fn cmin(options: &CminOptions) -> Result<CminOutcome, FuzzError> {
    if !options.input.is_dir() {
        return Err(FuzzError::InvalidOptions {
            reason: format!(
                "input corpus `{}` is not a directory",
                options.input.display()
            ),
        });
    }
    if !options.target.is_file() {
        return Err(FuzzError::InvalidOptions {
            reason: format!("target `{}` is not a file", options.target.display()),
        });
    }
    if options.output.exists() {
        if !options.output.is_dir() {
            return Err(FuzzError::InvalidOptions {
                reason: format!(
                    "output path `{}` is not a directory",
                    options.output.display()
                ),
            });
        }
        if count_files(&options.output)? > 0 {
            return Err(FuzzError::InvalidOptions {
                reason: format!(
                    "output directory `{}` is not empty; choose a new directory",
                    options.output.display()
                ),
            });
        }
    }

    let input_count = count_files(&options.input)?;
    let output = Command::new(&options.tool)
        .args(build_arguments(options))
        .envs(
            crate::with_afl_env(&options.env)
                .iter()
                .map(|(key, value)| (key, value)),
        )
        .output()
        .map_err(|source| FuzzError::ToolFailed {
            tool: "afl-cmin",
            reason: format!("could not start: {source}"),
        })?;

    if !output.status.success() {
        return Err(FuzzError::ToolFailed {
            tool: "afl-cmin",
            reason: format!(
                "exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    if !options.output.is_dir() {
        return Err(FuzzError::ToolFailed {
            tool: "afl-cmin",
            reason: format!(
                "did not create output directory `{}`",
                options.output.display()
            ),
        });
    }

    Ok(CminOutcome {
        input_count,
        output_count: count_files(&options.output)?,
        output: options.output.clone(),
    })
}

fn build_arguments(options: &CminOptions) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-i"),
        options.input.as_os_str().to_owned(),
        OsString::from("-o"),
        options.output.as_os_str().to_owned(),
        OsString::from("-m"),
        OsString::from("none"),
        OsString::from("--"),
        options.target.as_os_str().to_owned(),
    ];
    args.extend(options.target_args.iter().cloned());
    args
}

fn count_files(directory: &Path) -> Result<usize, FuzzError> {
    let entries = fs::read_dir(directory)
        .map_err(|source| FuzzError::io("read corpus directory", directory, source))?;
    let mut count = 0;
    for entry in entries {
        let entry =
            entry.map_err(|source| FuzzError::io("read corpus entry", directory, source))?;
        if entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect corpus entry", entry.path(), source))?
            .is_file()
        {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn setup() -> (tempfile::TempDir, CminOptions) {
        let workspace = tempfile::tempdir().unwrap();
        let target = workspace.path().join("target");
        fs::write(&target, b"#!/bin/sh\nexit 0\n").unwrap();
        let input = workspace.path().join("in");
        fs::create_dir_all(&input).unwrap();
        let mut file = fs::File::create(input.join("seed")).unwrap();
        file.write_all(b"seed").unwrap();
        let output = workspace.path().join("out");
        (workspace, CminOptions::new(&target, &input, &output))
    }

    #[test]
    fn command_uses_afl_cmin_flags_and_target_arguments() {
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
        assert_eq!(args[6], "--");
        assert!(args.contains(&"--flag".to_owned()));
    }

    #[test]
    fn non_empty_output_is_rejected() {
        let (workspace, options) = setup();
        fs::create_dir_all(&options.output).unwrap();
        fs::write(options.output.join("existing"), b"x").unwrap();
        let error = cmin(&options).unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
        assert!(workspace.path().exists());
    }

    #[test]
    fn missing_input_is_rejected() {
        let (_workspace, mut options) = setup();
        options.input = PathBuf::from("/nonexistent/redzone-corpus");
        let error = cmin(&options).unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
    }
}
