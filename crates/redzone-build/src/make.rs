use crate::artifacts::{copy_artifacts, discover_artifacts};
use crate::command::{CommandSpec, ensure_tool, log_path, prepare_build_dir, run};
use crate::error::BuildError;
use crate::flags::{env_for, make_variable_args};
use crate::options::{BuildOptions, BuildPass, BuildPassKind};
use std::fs;

pub(crate) fn build(options: &BuildOptions, kind: BuildPassKind) -> Result<BuildPass, BuildError> {
    ensure_tool("make")?;
    let source_root = fs::canonicalize(&options.source_root).map_err(|source| {
        BuildError::io("canonicalize source root", &options.source_root, source)
    })?;
    if !source_root.join("Makefile").is_file()
        && !source_root.join("makefile").is_file()
        && !source_root.join("GNUmakefile").is_file()
    {
        return Err(BuildError::MissingMakefile { path: source_root });
    }

    let artifact_dir = prepare_build_dir(&options.work_dir, &format!("make-{}", kind.as_str()))?;
    let mut logs = Vec::new();

    let clean_log = log_path(&options.work_dir, kind.as_str(), "clean");
    run(&CommandSpec {
        step: "clean".to_owned(),
        program: "make".to_owned(),
        args: vec!["clean".to_owned()],
        cwd: source_root.clone(),
        env: env_for(options, kind, false),
        log: clean_log.clone(),
    })?;
    logs.push(clean_log);

    let mut args = vec!["-j".to_owned(), options.jobs.to_string()];
    args.extend(make_variable_args(options, kind));
    if let Some(target) = &options.target {
        args.push(target.clone());
    }
    let build_log = log_path(&options.work_dir, kind.as_str(), "build");
    run(&CommandSpec {
        step: "build".to_owned(),
        program: "make".to_owned(),
        args,
        cwd: source_root.clone(),
        env: env_for(options, kind, false),
        log: build_log.clone(),
    })?;
    logs.push(build_log);

    let artifacts = discover_artifacts(&source_root)?;
    let copied = copy_artifacts(&artifacts, &artifact_dir)?;
    Ok(BuildPass {
        kind,
        build_dir: artifact_dir,
        artifacts: copied,
        compile_commands: None,
        logs,
    })
}
