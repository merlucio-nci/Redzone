#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use redzone_build::{BuildManifest, BuildOptions, BuildResult, BuildSystem, build};

const FIXTURE_C: &str = r"
int fixture_add(int left, int right) {
    return left + right;
}
";

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn cmake_source() -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    write(&source.path().join("fixture.c"), FIXTURE_C);
    write(
        &source.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.16)\nproject(fixture C)\nadd_library(fixture STATIC fixture.c)\n",
    );
    source
}

fn meson_source() -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    write(&source.path().join("fixture.c"), FIXTURE_C);
    write(
        &source.path().join("meson.build"),
        "project('fixture', 'c')\nstatic_library('fixture', 'fixture.c')\n",
    );
    source
}

fn make_source() -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    write(&source.path().join("fixture.c"), FIXTURE_C);
    write(
        &source.path().join("Makefile"),
        "CC ?= cc\nCFLAGS ?= -O2\n\nall: libfixture.a\n\nlibfixture.a: fixture.o\n\tar rcs $@ $^\n\nfixture.o: fixture.c\n\t$(CC) $(CFLAGS) -c $< -o $@\n\nclean:\n\trm -f libfixture.a fixture.o\n",
    );
    source
}

fn autotools_source() -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    write(&source.path().join("fixture.c"), FIXTURE_C);
    write(
        &source.path().join("configure.ac"),
        "AC_INIT([fixture], [1.0])\nAM_INIT_AUTOMAKE([foreign])\nAC_PROG_CC\nAC_PROG_RANLIB\nAC_CONFIG_FILES([Makefile])\nAC_OUTPUT\n",
    );
    write(
        &source.path().join("Makefile.am"),
        "lib_LIBRARIES = libfixture.a\nlibfixture_a_SOURCES = fixture.c\n",
    );
    source
}

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn require_tools(tools: &[&str]) -> bool {
    for tool in tools {
        if !tool_available(tool) {
            eprintln!("skipping ladder test: `{tool}` is not available");
            return false;
        }
    }
    true
}

fn build_fixture(source: &Path, system: BuildSystem) -> (BuildResult, tempfile::TempDir) {
    let work = tempfile::tempdir().unwrap();
    let mut options = BuildOptions::new(source, work.path().join("build"), system);
    options.jobs = 2;
    (build(&options).unwrap(), work)
}

fn assert_lib(result: &BuildResult) {
    for pass in [&result.asan, &result.cmplog] {
        assert!(
            pass.artifacts
                .iter()
                .any(|path| path.file_name().unwrap() == "libfixture.a"),
            "missing libfixture.a in {:?} artifacts: {:?}",
            pass.kind,
            pass.artifacts
        );
        assert!(
            pass.logs
                .iter()
                .any(|log| log.to_string_lossy().contains("-clean.log")),
            "missing clean log for {:?}",
            pass.kind
        );
        let build_log = pass
            .logs
            .iter()
            .find(|log| log.to_string_lossy().ends_with("-build.log"))
            .unwrap();
        let content = fs::read_to_string(build_log).unwrap();
        assert!(content.contains("-fsanitize=address,undefined"));
        assert!(content.contains("-fno-omit-frame-pointer"));
    }
    let asan_log = result
        .asan
        .logs
        .iter()
        .find(|log| log.to_string_lossy().ends_with("-build.log"))
        .unwrap();
    let cmplog_log = result
        .cmplog
        .logs
        .iter()
        .find(|log| log.to_string_lossy().ends_with("-build.log"))
        .unwrap();
    assert!(
        !fs::read_to_string(asan_log)
            .unwrap()
            .contains("AFL_LLVM_CMPLOG=1")
    );
    assert!(
        fs::read_to_string(cmplog_log)
            .unwrap()
            .contains("AFL_LLVM_CMPLOG=1")
    );
}

#[test]
fn cmake_dual_build() {
    if !require_tools(&["cmake", "afl-clang-lto", "afl-clang-lto++"]) {
        return;
    }
    let source = cmake_source();
    let (result, _work) = build_fixture(source.path(), BuildSystem::Cmake);
    assert_lib(&result);
    let commands = result.asan.compile_commands.as_ref().unwrap();
    let content = fs::read_to_string(commands).unwrap();
    assert!(content.contains("afl-clang-lto"));
}

#[test]
fn cmake_native_pass_and_manifest_are_written() {
    if !require_tools(&[
        "cmake",
        "afl-clang-lto",
        "afl-clang-lto++",
        "clang",
        "clang++",
    ]) {
        return;
    }
    let source = cmake_source();
    let work = tempfile::tempdir().unwrap();
    let mut options =
        BuildOptions::new(source.path(), work.path().join("build"), BuildSystem::Cmake);
    options.jobs = 2;
    options.with_native = true;
    let result = build(&options).unwrap();
    let native = result.native.as_ref().unwrap();
    assert!(
        native
            .artifacts
            .iter()
            .any(|path| path.file_name().unwrap() == "libfixture.a")
    );
    let native_log = native
        .logs
        .iter()
        .find(|log| log.to_string_lossy().ends_with("-build.log"))
        .unwrap();
    let text = fs::read_to_string(native_log).unwrap();
    assert!(!text.contains("-fsanitize=address,undefined"));

    let manifest = BuildManifest::load(&result.manifest_path).unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.build_system, "cmake");
    assert!(manifest.compile_commands.is_some());
    assert!(!manifest.native_artifacts.is_empty());
    assert!(
        manifest
            .include_dirs
            .iter()
            .any(|path| path.ends_with("include") || path == source.path())
    );
}

#[test]
fn meson_dual_build() {
    if !require_tools(&["meson", "ninja", "afl-clang-lto", "afl-clang-lto++"]) {
        return;
    }
    let source = meson_source();
    let (result, _work) = build_fixture(source.path(), BuildSystem::Meson);
    assert_lib(&result);
    assert!(result.asan.compile_commands.is_some());
}

#[test]
fn make_dual_build() {
    if !require_tools(&["make", "ar", "afl-clang-lto", "afl-clang-lto++"]) {
        return;
    }
    let source = make_source();
    let (result, _work) = build_fixture(source.path(), BuildSystem::Make);
    assert_lib(&result);
}

#[test]
fn autotools_dual_build_uses_noopt_during_configure_only() {
    if !require_tools(&[
        "autoreconf",
        "make",
        "ar",
        "afl-clang-lto",
        "afl-clang-lto++",
    ]) {
        return;
    }
    let source = autotools_source();
    let (result, _work) = build_fixture(source.path(), BuildSystem::Autotools);
    assert_lib(&result);

    let configure_log = result
        .asan
        .logs
        .iter()
        .find(|log| log.to_string_lossy().ends_with("-configure.log"))
        .unwrap();
    assert!(
        fs::read_to_string(configure_log)
            .unwrap()
            .contains("AFL_NOOPT=1")
    );
    let build_log = result
        .asan
        .logs
        .iter()
        .find(|log| log.to_string_lossy().ends_with("-build.log"))
        .unwrap();
    assert!(
        !fs::read_to_string(build_log)
            .unwrap()
            .contains("AFL_NOOPT=1")
    );
}

#[test]
fn unknown_build_system_is_rejected() {
    let source = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let options = BuildOptions::new(source.path(), work.path(), BuildSystem::Unknown);
    let error = build(&options).unwrap_err();
    assert!(matches!(
        error,
        redzone_build::BuildError::UnknownBuildSystem { .. }
    ));
}

#[test]
fn missing_makefile_is_rejected() {
    let source = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let options = BuildOptions::new(source.path(), work.path(), BuildSystem::Make);
    let error = build(&options).unwrap_err();
    assert!(matches!(
        error,
        redzone_build::BuildError::MissingMakefile { .. }
    ));
}

#[test]
fn log_paths_are_under_work_dir() {
    let _ = PathBuf::from("/tmp");
    let source = cmake_source();
    if !require_tools(&["cmake", "afl-clang-lto", "afl-clang-lto++"]) {
        return;
    }
    let (result, _work) = build_fixture(source.path(), BuildSystem::Cmake);
    assert!(
        result
            .asan
            .logs
            .iter()
            .all(|log| log.starts_with(result.work_dir.join("logs")))
    );
}
