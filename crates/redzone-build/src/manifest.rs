use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::BuildError;
use crate::options::{BuildOptions, BuildPass};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildManifest {
    pub schema_version: u32,

    pub source_root: PathBuf,

    pub work_dir: PathBuf,

    pub build_system: String,

    pub compile_commands: Option<PathBuf>,

    pub include_dirs: Vec<PathBuf>,

    pub asan_artifacts: Vec<PathBuf>,

    pub cmplog_artifacts: Vec<PathBuf>,

    pub native_artifacts: Vec<PathBuf>,

    pub auto_dictionary: Option<PathBuf>,

    pub sanitize_exclusions: Vec<String>,
}

impl BuildManifest {
    pub fn load(path: &Path) -> Result<Self, BuildError> {
        let text = fs::read_to_string(path)
            .map_err(|source| BuildError::io("read build manifest", path, source))?;
        serde_json::from_str(&text).map_err(|error| BuildError::InvalidOptions {
            reason: format!(
                "could not parse build manifest `{}`: {error}",
                path.display()
            ),
        })
    }
}

#[derive(Debug, Deserialize)]
struct CompileCommand {
    directory: PathBuf,
    arguments: Vec<String>,
}

pub(crate) fn write_manifest(
    options: &BuildOptions,
    asan: &BuildPass,
    cmplog: &BuildPass,
    native: Option<&BuildPass>,
    auto_dictionary: Option<PathBuf>,
) -> Result<PathBuf, BuildError> {
    let manifest = BuildManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        source_root: options.source_root.clone(),
        work_dir: options.work_dir.clone(),
        build_system: options.build_system.as_str().to_owned(),
        compile_commands: asan.compile_commands.clone(),
        include_dirs: collect_include_dirs(options, asan),
        asan_artifacts: asan.artifacts.clone(),
        cmplog_artifacts: cmplog.artifacts.clone(),
        native_artifacts: native.map_or_else(Vec::new, |pass| pass.artifacts.clone()),
        auto_dictionary,
        sanitize_exclusions: options.sanitize_exclusions.clone(),
    };
    let path = options.work_dir.join("build_manifest.json");
    let json =
        serde_json::to_string_pretty(&manifest).map_err(|error| BuildError::InvalidOptions {
            reason: format!("could not serialize build manifest: {error}"),
        })?;
    fs::write(&path, json)
        .map_err(|source| BuildError::io("write build manifest", &path, source))?;
    Ok(path)
}

fn collect_include_dirs(options: &BuildOptions, asan: &BuildPass) -> Vec<PathBuf> {
    let mut dirs = BTreeSet::new();
    insert_dir(&mut dirs, &options.source_root);
    insert_dir(&mut dirs, &options.source_root.join("include"));
    insert_dir(&mut dirs, &asan.build_dir);
    insert_dir(&mut dirs, &asan.build_dir.join("include"));
    if let Some(path) = &asan.compile_commands
        && let Ok(commands) = load_compile_commands(path)
    {
        for command in commands {
            for directory in include_directories(&command.arguments) {
                let resolved = if directory.is_absolute() {
                    directory
                } else {
                    command.directory.join(directory)
                };
                insert_dir(&mut dirs, &resolved);
            }
        }
    }
    dirs.into_iter().collect()
}

fn load_compile_commands(path: &Path) -> Result<Vec<CompileCommand>, BuildError> {
    let text = fs::read_to_string(path)
        .map_err(|source| BuildError::io("read compile database", path, source))?;
    serde_json::from_str(&text).map_err(|error| BuildError::InvalidOptions {
        reason: format!(
            "could not parse compile database `{}`: {error}",
            path.display()
        ),
    })
}

fn include_directories(arguments: &[String]) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "-I" || argument == "-isystem" {
            if let Some(directory) = arguments.get(index + 1) {
                directories.push(PathBuf::from(directory));
            }
            index += 2;
            continue;
        }
        if let Some(directory) = argument.strip_prefix("-isystem") {
            if !directory.is_empty() {
                directories.push(PathBuf::from(directory));
            }
        } else if let Some(directory) = argument.strip_prefix("-I")
            && !directory.is_empty()
            && directory != "-"
        {
            directories.push(PathBuf::from(directory));
        }
        index += 1;
    }
    directories
}

fn insert_dir(dirs: &mut BTreeSet<PathBuf>, directory: &Path) {
    if let Ok(canonical) = fs::canonicalize(directory)
        && canonical.is_dir()
    {
        dirs.insert(canonical);
    }
}

pub(crate) fn sanitize_auto_dictionary(path: &Path) -> Result<Option<PathBuf>, BuildError> {
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)
        .map_err(|source| BuildError::io("read auto dictionary", path, source))?;
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if valid_dictionary_line(line) && seen.insert(line.to_owned()) {
            entries.push(line.to_owned());
        }
    }
    if entries.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(None);
    }
    let mut output = entries.join("\n");
    output.push('\n');
    fs::write(path, output)
        .map_err(|source| BuildError::io("write sanitized auto dictionary", path, source))?;
    Ok(Some(path.to_path_buf()))
}

fn valid_dictionary_line(line: &str) -> bool {
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let quoted = |value: &str| value.len() >= 2 && value.starts_with('"') && value.ends_with('"');
    if quoted(line) {
        return true;
    }
    line.split_once('=')
        .is_some_and(|(name, value)| !name.trim().is_empty() && quoted(value.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::BuildPassKind;
    use redzone_ingest::BuildSystem;

    fn options(root: &Path, work: &Path) -> BuildOptions {
        let mut options = BuildOptions::new(root, work, BuildSystem::Make);
        options.jobs = 1;
        options
    }

    fn pass(kind: BuildPassKind, build_dir: &Path) -> BuildPass {
        BuildPass {
            kind,
            build_dir: build_dir.to_path_buf(),
            artifacts: Vec::new(),
            compile_commands: None,
            logs: Vec::new(),
        }
    }

    #[test]
    fn manifest_round_trips_and_populates_build_includes() {
        let root = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let build_dir = work.path().join("build");
        fs::create_dir_all(build_dir.join("include")).unwrap();
        let header = root.path().join("include");
        fs::create_dir_all(&header).unwrap();
        let generated = build_dir.join("generated");
        fs::create_dir_all(&generated).unwrap();
        let commands = work.path().join("compile_commands.json");
        let json = format!(
            "[{{\"directory\":\"{}\",\"arguments\":[\"cc\",\"-I{}\",\"-isystem\",\"{}\",\"-c\",\"a.c\"]}}]",
            root.path().display(),
            generated.display(),
            header.display()
        );
        fs::write(&commands, json).unwrap();
        let mut asan = pass(BuildPassKind::Asan, &build_dir);
        asan.compile_commands = Some(commands);
        let cmplog = pass(BuildPassKind::Cmplog, &build_dir);
        let manifest_path = write_manifest(
            &options(root.path(), work.path()),
            &asan,
            &cmplog,
            None,
            None,
        )
        .unwrap();
        let manifest = BuildManifest::load(&manifest_path).unwrap();
        assert_eq!(manifest.schema_version, 1);
        assert!(manifest.include_dirs.iter().any(|path| path == &generated));
        assert!(manifest.include_dirs.iter().any(|path| path == &header));
        assert_eq!(manifest.auto_dictionary, None);
    }

    #[test]
    fn auto_dictionary_is_sanitized_and_deduplicated() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("auto.dict");
        fs::write(
            &path,
            "foo=\"bar\"\nfoo=\"bar\"\n\"literal\"\nmalformed\n\n# comment\nbaz=\"qux\"\n",
        )
        .unwrap();
        let sanitized = sanitize_auto_dictionary(&path).unwrap().unwrap();
        let text = fs::read_to_string(sanitized).unwrap();
        assert_eq!(text, "foo=\"bar\"\n\"literal\"\nbaz=\"qux\"\n");
    }

    #[test]
    fn empty_auto_dictionary_becomes_none() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("auto.dict");
        fs::write(&path, "\nmalformed\n").unwrap();
        assert_eq!(sanitize_auto_dictionary(&path).unwrap(), None);
        assert!(!path.exists());
    }

    #[test]
    fn include_parser_handles_joined_and_split_flags() {
        let dirs = include_directories(&[
            "clang".to_owned(),
            "-I/a".to_owned(),
            "-I".to_owned(),
            "/b".to_owned(),
            "-isystem/c".to_owned(),
            "-isystem".to_owned(),
            "/d".to_owned(),
        ]);
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/c"),
                PathBuf::from("/d")
            ]
        );
    }
}
