use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::BuildError;

const MAX_DEPTH: usize = 6;

pub(crate) fn discover_artifacts(root: &Path) -> Result<Vec<PathBuf>, BuildError> {
    let mut artifacts = Vec::new();
    walk(root, 0, &mut artifacts)?;
    artifacts.sort();
    artifacts.dedup();
    Ok(artifacts)
}

fn walk(directory: &Path, depth: usize, artifacts: &mut Vec<PathBuf>) -> Result<(), BuildError> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let entries = fs::read_dir(directory)
        .map_err(|source| BuildError::io("read build directory", directory, source))?;
    for entry in entries {
        let entry =
            entry.map_err(|source| BuildError::io("read build entry", directory, source))?;
        let file_type = entry
            .file_type()
            .map_err(|source| BuildError::io("inspect build entry", entry.path(), source))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if should_skip_dir(&entry.file_name().to_string_lossy()) {
                continue;
            }
            walk(&entry.path(), depth + 1, artifacts)?;
        } else if file_type.is_file() && is_artifact(&entry.path()) {
            artifacts.push(entry.path());
        }
    }
    Ok(())
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        "CMakeFiles"
            | "CMakeScratch"
            | "meson-private"
            | "meson-logs"
            | ".git"
            | "autom4te.cache"
            | "Testing"
    )
}

fn is_artifact(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = Path::new(&name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    if extension.eq_ignore_ascii_case("a")
        || extension.eq_ignore_ascii_case("so")
        || extension.eq_ignore_ascii_case("dylib")
        || name.contains(".so.")
    {
        return true;
    }
    is_elf_executable(path)
}

#[cfg(unix)]
fn is_elf_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if metadata.permissions().mode() & 0o111 == 0 {
        return false;
    }
    let mut header = [0_u8; 4];
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    header == *b"\x7fELF"
}

#[cfg(not(unix))]
fn is_elf_executable(_path: &Path) -> bool {
    false
}

pub(crate) fn copy_artifacts(
    artifacts: &[PathBuf],
    destination: &Path,
) -> Result<Vec<PathBuf>, BuildError> {
    fs::create_dir_all(destination)
        .map_err(|source| BuildError::io("create artifact directory", destination, source))?;
    let mut copied = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        let Some(name) = artifact.file_name() else {
            continue;
        };
        let target = destination.join(name);
        fs::copy(artifact, &target)
            .map_err(|source| BuildError::io("copy build artifact", artifact, source))?;
        copied.push(target);
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_libraries_and_elf_executables() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("libfixture.a"), b"archive").unwrap();
        fs::write(root.path().join("libfixture.so.1"), b"shared").unwrap();
        let binary = root.path().join("fixture");
        fs::write(&binary, b"\x7fELFrest").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(root.path().join("notes.txt"), b"not an artifact").unwrap();

        let artifacts = discover_artifacts(root.path()).unwrap();
        assert!(artifacts.iter().any(|path| path.ends_with("libfixture.a")));
        assert!(
            artifacts
                .iter()
                .any(|path| path.ends_with("libfixture.so.1"))
        );
        assert!(artifacts.iter().any(|path| path.ends_with("fixture")));
        assert!(!artifacts.iter().any(|path| path.ends_with("notes.txt")));
    }

    #[test]
    fn copies_artifacts() {
        let root = tempfile::tempdir().unwrap();
        let artifact = root.path().join("libfixture.a");
        fs::write(&artifact, b"archive").unwrap();
        let destination = root.path().join("copied");
        let copied = copy_artifacts(&[artifact], &destination).unwrap();
        assert_eq!(copied.len(), 1);
        assert_eq!(fs::read(&copied[0]).unwrap(), b"archive");
    }
}
