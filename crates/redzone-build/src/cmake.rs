use std::fs;
use std::path::{Path, PathBuf};

use crate::artifacts::discover_artifacts;
use crate::command::{CommandSpec, ensure_tool, log_path, prepare_build_dir, run};
use crate::error::BuildError;
use crate::flags::{compile_config, env_for};
use crate::options::{BuildOptions, BuildPass, BuildPassKind};

fn inject_text(options: &BuildOptions, kind: BuildPassKind) -> String {
    let config = compile_config(kind, &options.sanitize_exclusions);
    if kind == BuildPassKind::Native {
        format!("add_compile_options({})\n", config.cflags)
    } else {
        format!(
            "add_compile_options({})\nadd_link_options({})\n",
            config.cflags, config.ldflags
        )
    }
}

pub(crate) fn build(options: &BuildOptions, kind: BuildPassKind) -> Result<BuildPass, BuildError> {
    ensure_tool("cmake")?;
    let source_root = fs::canonicalize(&options.source_root).map_err(|source| {
        BuildError::io("canonicalize source root", &options.source_root, source)
    })?;
    let build_dir = prepare_build_dir(&options.work_dir, &format!("cmake-{}", kind.as_str()))?;
    let inject = write_inject(&options.work_dir, options, kind)?;
    let config = compile_config(kind, &options.sanitize_exclusions);
    let mut logs = Vec::new();

    let configure_log = log_path(&options.work_dir, kind.as_str(), "configure");
    run(&CommandSpec {
        step: "configure".to_owned(),
        program: "cmake".to_owned(),
        args: vec![
            "-S".to_owned(),
            source_root.to_string_lossy().into_owned(),
            "-B".to_owned(),
            build_dir.to_string_lossy().into_owned(),
            format!("-DCMAKE_C_COMPILER={}", config.cc),
            format!("-DCMAKE_CXX_COMPILER={}", config.cxx),
            format!(
                "-DCMAKE_PROJECT_TOP_LEVEL_INCLUDES={}",
                inject.to_string_lossy()
            ),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON".to_owned(),
            "-DBUILD_SHARED_LIBS=OFF".to_owned(),
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo".to_owned(),
        ],
        cwd: build_dir.clone(),
        env: env_for(options, kind, false),
        log: configure_log.clone(),
    })?;
    logs.push(configure_log);

    let clean_log = log_path(&options.work_dir, kind.as_str(), "clean");
    run(&CommandSpec {
        step: "clean".to_owned(),
        program: "cmake".to_owned(),
        args: vec![
            "--build".to_owned(),
            build_dir.to_string_lossy().into_owned(),
            "--target".to_owned(),
            "clean".to_owned(),
        ],
        cwd: build_dir.clone(),
        env: env_for(options, kind, false),
        log: clean_log.clone(),
    })?;
    logs.push(clean_log);

    let mut build_args = vec![
        "--build".to_owned(),
        build_dir.to_string_lossy().into_owned(),
        "--parallel".to_owned(),
        options.jobs.to_string(),
    ];
    if let Some(target) = &options.target {
        build_args.push("--target".to_owned());
        build_args.push(target.clone());
    }
    let build_log = log_path(&options.work_dir, kind.as_str(), "build");
    run(&CommandSpec {
        step: "build".to_owned(),
        program: "cmake".to_owned(),
        args: build_args,
        cwd: build_dir.clone(),
        env: env_for(options, kind, false),
        log: build_log.clone(),
    })?;
    logs.push(build_log);

    let artifacts = discover_artifacts(&build_dir)?;
    let compile_commands = build_dir.join("compile_commands.json");
    Ok(BuildPass {
        kind,
        build_dir,
        artifacts,
        compile_commands: compile_commands.is_file().then_some(compile_commands),
        logs,
    })
}

fn write_inject(
    work_dir: &Path,
    options: &BuildOptions,
    kind: BuildPassKind,
) -> Result<PathBuf, BuildError> {
    let path = work_dir.join(format!("afl-cmake-inject-{}.cmake", kind.as_str()));
    fs::write(&path, inject_text(options, kind))
        .map_err(|source| BuildError::io("write CMake flag injection file", &path, source))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> BuildOptions {
        let mut options = BuildOptions::new(".", "work", redzone_ingest::BuildSystem::Cmake);
        options.jobs = 1;
        options
    }

    #[test]
    fn inject_uses_top_level_compile_options_not_flag_init() {
        let text = inject_text(&options(), BuildPassKind::Asan);
        assert!(text.contains("add_compile_options"));
        assert!(text.contains("add_link_options"));
        assert!(text.contains("-fsanitize=address,undefined"));
        assert!(!text.contains("CMAKE_C_FLAGS_INIT"));

        let native = inject_text(&options(), BuildPassKind::Native);
        assert!(!native.contains("-fsanitize"));
        assert!(!native.contains("add_link_options"));
    }

    #[test]
    fn inject_file_is_written() {
        let work = tempfile::tempdir().unwrap();
        let path = write_inject(work.path(), &options(), BuildPassKind::Asan).unwrap();
        assert!(path.is_file());
    }
}
