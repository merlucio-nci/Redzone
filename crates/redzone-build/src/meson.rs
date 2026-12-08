use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::artifacts::discover_artifacts;
use crate::command::{CommandSpec, ensure_tool, log_path, prepare_build_dir, run};
use crate::error::BuildError;
use crate::flags::{compile_config, env_for};
use crate::options::{BuildOptions, BuildPass, BuildPassKind};

fn native_text(options: &BuildOptions, kind: BuildPassKind) -> String {
    let config = compile_config(kind, &options.sanitize_exclusions);
    let c_args = config
        .cflags
        .split_whitespace()
        .map(|flag| format!("'{flag}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut text = format!("[built-in options]\nc_args = [{c_args}]\ncpp_args = [{c_args}]\n");
    if kind != BuildPassKind::Native {
        let _ = write!(
            text,
            "c_link_args = ['{}']\ncpp_link_args = ['{}']\n",
            config.ldflags, config.ldflags
        );
    }
    text
}

pub(crate) fn build(options: &BuildOptions, kind: BuildPassKind) -> Result<BuildPass, BuildError> {
    ensure_tool("meson")?;
    ensure_tool("ninja")?;
    let source_root = fs::canonicalize(&options.source_root).map_err(|source| {
        BuildError::io("canonicalize source root", &options.source_root, source)
    })?;
    let build_dir = prepare_build_dir(&options.work_dir, &format!("meson-{}", kind.as_str()))?;
    let native_file = write_native_file(&options.work_dir, options, kind)?;
    let mut logs = Vec::new();

    let setup_log = log_path(&options.work_dir, kind.as_str(), "setup");
    run(&CommandSpec {
        step: "setup".to_owned(),
        program: "meson".to_owned(),
        args: vec![
            "setup".to_owned(),
            build_dir.to_string_lossy().into_owned(),
            source_root.to_string_lossy().into_owned(),
            "--native-file".to_owned(),
            native_file.to_string_lossy().into_owned(),
            "--buildtype=plain".to_owned(),
            "-Ddefault_library=static".to_owned(),
        ],
        cwd: build_dir.clone(),
        env: env_for(options, kind, false),
        log: setup_log.clone(),
    })?;
    logs.push(setup_log);

    let clean_log = log_path(&options.work_dir, kind.as_str(), "clean");
    run(&CommandSpec {
        step: "clean".to_owned(),
        program: "ninja".to_owned(),
        args: vec![
            "-C".to_owned(),
            build_dir.to_string_lossy().into_owned(),
            "clean".to_owned(),
        ],
        cwd: build_dir.clone(),
        env: env_for(options, kind, false),
        log: clean_log.clone(),
    })?;
    logs.push(clean_log);

    let mut build_args = vec![
        "compile".to_owned(),
        "-C".to_owned(),
        build_dir.to_string_lossy().into_owned(),
        "-j".to_owned(),
        options.jobs.to_string(),
    ];
    if let Some(target) = &options.target {
        build_args.push(target.clone());
    }
    let build_log = log_path(&options.work_dir, kind.as_str(), "build");
    run(&CommandSpec {
        step: "build".to_owned(),
        program: "meson".to_owned(),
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

fn write_native_file(
    work_dir: &Path,
    options: &BuildOptions,
    kind: BuildPassKind,
) -> Result<PathBuf, BuildError> {
    let path = work_dir.join(format!("meson-native-{}.ini", kind.as_str()));
    fs::write(&path, native_text(options, kind))
        .map_err(|source| BuildError::io("write Meson native file", &path, source))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> BuildOptions {
        let mut options = BuildOptions::new(".", "work", redzone_ingest::BuildSystem::Meson);
        options.jobs = 1;
        options
    }

    #[test]
    fn native_file_sets_sanitizer_options() {
        let text = native_text(&options(), BuildPassKind::Asan);
        assert!(text.contains("c_args"));
        assert!(text.contains("-fsanitize=address,undefined"));
        assert!(text.contains("-fno-omit-frame-pointer"));
        assert!(text.contains("c_link_args"));

        let native = native_text(&options(), BuildPassKind::Native);
        assert!(!native.contains("-fsanitize"));
        assert!(!native.contains("c_link_args"));
    }
}
