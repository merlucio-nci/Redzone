use std::path::Path;

use crate::error::IngestError;
use crate::model::{BuildSystem, Detection};

pub fn detect_build_systems(root: &Path) -> Result<Detection, IngestError> {
    if !root.is_dir() {
        return Err(IngestError::NotDirectory {
            path: root.to_path_buf(),
        });
    }

    let mut candidates = Vec::new();
    let mut evidence = Vec::new();

    if root.join("CMakeLists.txt").is_file() {
        candidates.push(BuildSystem::Cmake);
        evidence.push("CMakeLists.txt".to_owned());
    }

    let mut autotools = false;
    for file in ["configure", "configure.ac", "configure.in"] {
        if root.join(file).is_file() {
            autotools = true;
            evidence.push(file.to_owned());
        }
    }
    if autotools {
        candidates.push(BuildSystem::Autotools);
    }

    if root.join("meson.build").is_file() {
        candidates.push(BuildSystem::Meson);
        evidence.push("meson.build".to_owned());
    }

    for file in ["Makefile", "makefile", "GNUmakefile"] {
        if root.join(file).is_file() {
            candidates.push(BuildSystem::Make);
            evidence.push(file.to_owned());
            break;
        }
    }

    let primary = candidates.first().copied().unwrap_or(BuildSystem::Unknown);
    Ok(Detection {
        primary,
        candidates,
        evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn detects_cmake_before_make() {
        let root = tempfile::tempdir().unwrap();
        write(&root.path().join("CMakeLists.txt"), "project(x C)");
        write(&root.path().join("Makefile"), "all:");
        let detection = detect_build_systems(root.path()).unwrap();
        assert_eq!(detection.primary, BuildSystem::Cmake);
        assert_eq!(
            detection.candidates,
            vec![BuildSystem::Cmake, BuildSystem::Make]
        );
        assert_eq!(detection.evidence, vec!["CMakeLists.txt", "Makefile"]);
    }

    #[test]
    fn detects_autotools_from_configure_ac() {
        let root = tempfile::tempdir().unwrap();
        write(&root.path().join("configure.ac"), "AC_INIT([x], [1])");
        let detection = detect_build_systems(root.path()).unwrap();
        assert_eq!(detection.primary, BuildSystem::Autotools);
        assert!(detection.is_known());
    }

    #[test]
    fn detects_meson_before_make() {
        let root = tempfile::tempdir().unwrap();
        write(&root.path().join("meson.build"), "project('x', 'c')");
        write(&root.path().join("Makefile"), "all:");
        let detection = detect_build_systems(root.path()).unwrap();
        assert_eq!(detection.primary, BuildSystem::Meson);
        assert_eq!(
            detection.candidates,
            vec![BuildSystem::Meson, BuildSystem::Make]
        );
    }

    #[test]
    fn unknown_tree_is_not_an_error() {
        let root = tempfile::tempdir().unwrap();
        let detection = detect_build_systems(root.path()).unwrap();
        assert_eq!(detection.primary, BuildSystem::Unknown);
        assert!(detection.candidates.is_empty());
        assert!(!detection.is_known());
    }

    #[test]
    fn file_path_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("source.c");
        write(&file, "int main(void) { return 0; }");
        let error = detect_build_systems(&file).unwrap_err();
        assert!(matches!(error, IngestError::NotDirectory { .. }));
    }
}
