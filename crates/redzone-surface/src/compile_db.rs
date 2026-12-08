use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::SurfaceError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompileCommand {
    pub file: PathBuf,
    pub directory: PathBuf,
    pub arguments: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawCommand {
    directory: String,
    file: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    arguments: Option<Vec<String>>,
}

#[must_use]
pub(crate) fn find_compile_commands(root: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return path.is_file().then(|| path.to_path_buf());
    }
    [
        root.join("compile_commands.json"),
        root.join("build/compile_commands.json"),
        root.join("build/cmake-asan/compile_commands.json"),
        root.join("cmake-asan/compile_commands.json"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

pub(crate) fn load_compile_commands(path: &Path) -> Result<Vec<CompileCommand>, SurfaceError> {
    let text = fs::read_to_string(path)
        .map_err(|source| SurfaceError::io("read compile database", path, source))?;
    let raw: Vec<RawCommand> =
        serde_json::from_str(&text).map_err(|error| SurfaceError::CompileDatabase {
            path: path.to_path_buf(),
            reason: error.to_string(),
        })?;

    let mut commands = Vec::new();
    for command in raw {
        let directory = PathBuf::from(command.directory);
        let file = if Path::new(&command.file).is_absolute() {
            PathBuf::from(&command.file)
        } else {
            directory.join(&command.file)
        };
        if !is_source(&file) {
            continue;
        }
        let arguments = command
            .arguments
            .unwrap_or_else(|| split_command(command.command.as_deref().unwrap_or_default()));
        let arguments = normalize_arguments(arguments, &file);
        commands.push(CompileCommand {
            file,
            directory,
            arguments,
        });
    }
    commands.sort_by(|left, right| left.file.cmp(&right.file));
    commands.dedup_by(|left, right| left.file == right.file);
    Ok(commands)
}

pub(crate) fn find_sources(root: &Path) -> Result<Vec<PathBuf>, SurfaceError> {
    let mut sources = Vec::new();
    walk(root, 0, &mut sources)?;
    sources.sort();
    sources.dedup();
    Ok(sources)
}

pub(crate) fn fallback_arguments(
    root: &Path,
    file: &Path,
    include_dirs: &[PathBuf],
) -> Vec<String> {
    let mut arguments = vec![
        format!("-I{}", root.display()),
        format!("-I{}", root.join("include").display()),
        format!("-I{}", root.join("src").display()),
    ];
    for include in include_dirs {
        arguments.push(format!("-I{}", include.display()));
    }
    if matches!(
        file.extension().and_then(|extension| extension.to_str()),
        Some("cc" | "cpp" | "cxx")
    ) {
        arguments.push("-x".to_owned());
        arguments.push("c++".to_owned());
        arguments.push("-std=c++17".to_owned());
    } else {
        arguments.push("-x".to_owned());
        arguments.push("c".to_owned());
        arguments.push("-std=c11".to_owned());
    }
    arguments
}

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("c" | "cc" | "cpp" | "cxx")
    )
}

fn walk(directory: &Path, depth: usize, sources: &mut Vec<PathBuf>) -> Result<(), SurfaceError> {
    if depth > 6 {
        return Ok(());
    }
    let entries = fs::read_dir(directory)
        .map_err(|source| SurfaceError::io("read source directory", directory, source))?;
    for entry in entries {
        let entry =
            entry.map_err(|source| SurfaceError::io("read source entry", directory, source))?;
        let file_type = entry
            .file_type()
            .map_err(|source| SurfaceError::io("inspect source entry", entry.path(), source))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(
                name.as_ref(),
                ".git" | "target" | "build" | "CMakeFiles" | "meson-private" | "autom4te.cache"
            ) {
                continue;
            }
            walk(&entry.path(), depth + 1, sources)?;
        } else if file_type.is_file() && is_source(&entry.path()) {
            sources.push(entry.path());
        }
    }
    Ok(())
}

fn normalize_arguments(mut arguments: Vec<String>, file: &Path) -> Vec<String> {
    if let Some(first) = arguments.first() {
        let name = Path::new(first)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.contains("clang")
            || name == "cc"
            || name == "gcc"
            || name == "ccache"
            || name == "sccache"
        {
            arguments.remove(0);
        }
    }
    let mut normalized = Vec::new();
    let mut skip_next = false;
    for argument in arguments {
        if skip_next {
            skip_next = false;
            continue;
        }
        if argument == "-c" {
            continue;
        }
        if argument == "-o" {
            skip_next = true;
            continue;
        }
        if matches!(argument.as_str(), "-M" | "-MM" | "-MD" | "-MMD" | "-MP") {
            continue;
        }
        if matches!(argument.as_str(), "-MF" | "-MT" | "-MQ" | "-MJ") {
            skip_next = true;
            continue;
        }
        if argument.starts_with("-Wp,-M") {
            continue;
        }
        if Path::new(&argument) == file || Path::new(&argument).file_name() == file.file_name() {
            continue;
        }
        normalized.push(argument);
    }
    normalized
}

fn split_command(command: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in command.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '\'' | '"' if quote == Some(character) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(character),
            character if character.is_whitespace() && quote.is_none() => {
                if !current.is_empty() {
                    arguments.push(current.clone());
                    current.clear();
                }
            }
            character => current.push(character),
        }
    }
    if escaped {
        current.push('\\');
    }
    if !current.is_empty() {
        arguments.push(current);
    }
    arguments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_splitting_handles_quotes() {
        assert_eq!(
            split_command("cc -I\"a b\" -DX=1 file.c"),
            vec!["cc", "-Ia b", "-DX=1", "file.c"]
        );
    }

    #[test]
    fn command_splitting_handles_backslash_escaped_quotes() {
        assert_eq!(
            split_command(r#"cc -DSOURCE_DIR=\"/src/test\" file.c"#),
            vec!["cc", "-DSOURCE_DIR=\"/src/test\"", "file.c"]
        );
    }

    #[test]
    fn dependency_generation_flags_are_removed() {
        let arguments = [
            "clang",
            "-MD",
            "-MP",
            "-MF",
            ".deps/x.Tpo",
            "-MT",
            "x.o",
            "-c",
            "x.c",
            "-o",
            "x.o",
            "-I.",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        let normalized = normalize_arguments(arguments, Path::new("x.c"));
        assert_eq!(normalized, vec!["-I."]);
    }

    #[test]
    fn compile_db_paths_are_resolved_relative_to_directory() {
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("compile_commands.json");
        fs::write(
            &db,
            r#"[{"directory":"/tmp","file":"a.c","arguments":["clang","-c","a.c","-o","a.o"]}]"#,
        )
        .unwrap();
        let commands = load_compile_commands(&db).unwrap();
        assert_eq!(commands.len(), 1);
        assert!(commands[0].arguments.is_empty());
    }
}
