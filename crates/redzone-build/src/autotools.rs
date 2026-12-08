use crate::artifacts::discover_artifacts;
use crate::command::{CommandSpec, ensure_tool, log_path, prepare_build_dir, run};
use crate::error::BuildError;
use crate::flags::{compile_config, env_for};
use crate::options::{BuildOptions, BuildPass, BuildPassKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) fn build(options: &BuildOptions, kind: BuildPassKind) -> Result<BuildPass, BuildError> {
    ensure_tool("make")?;
    let source_root = fs::canonicalize(&options.source_root).map_err(|source| {
        BuildError::io("canonicalize source root", &options.source_root, source)
    })?;
    let configure = source_root.join("configure");
    if !configure.is_file() {
        if !source_root.join("configure.ac").is_file()
            && !source_root.join("configure.in").is_file()
        {
            return Err(BuildError::MissingConfigure { path: source_root });
        }
        ensure_tool("autoreconf")?;
        if needs_autopoint(&source_root) && !tool_exists("autopoint") {
            return Err(BuildError::MissingAutopoint {
                path: source_root.clone(),
            });
        }
        let log = log_path(&options.work_dir, kind.as_str(), "autoreconf");
        run(&CommandSpec {
            step: "autoreconf".to_owned(),
            program: "autoreconf".to_owned(),
            args: vec!["-fi".to_owned()],
            cwd: source_root.clone(),
            env: env_for(options, kind, false),
            log: log.clone(),
        })?;
        if !configure.is_file() {
            return Err(BuildError::MissingConfigure { path: source_root });
        }
    }

    let build_dir = prepare_build_dir(&options.work_dir, &format!("autotools-{}", kind.as_str()))?;
    let (compile_log, wrapper_env) = prepare_compile_wrappers(&build_dir, kind)?;
    let mut logs = Vec::new();

    let configure_log = log_path(&options.work_dir, kind.as_str(), "configure");
    run(&CommandSpec {
        step: "configure".to_owned(),
        program: configure.to_string_lossy().into_owned(),
        args: vec!["--disable-shared".to_owned(), "--enable-static".to_owned()],
        cwd: build_dir.clone(),
        env: with_wrapper_env(env_for(options, kind, true), &wrapper_env),
        log: configure_log.clone(),
    })?;
    logs.push(configure_log);

    let clean_log = log_path(&options.work_dir, kind.as_str(), "clean");
    run(&CommandSpec {
        step: "clean".to_owned(),
        program: "make".to_owned(),
        args: vec!["clean".to_owned()],
        cwd: build_dir.clone(),
        env: with_wrapper_env(env_for(options, kind, false), &wrapper_env),
        log: clean_log.clone(),
    })?;
    logs.push(clean_log);

    let build_log = log_path(&options.work_dir, kind.as_str(), "build");
    let mut args = vec!["-j".to_owned(), options.jobs.to_string()];
    if let Some(target) = &options.target {
        args.push(target.clone());
    }
    run(&CommandSpec {
        step: "build".to_owned(),
        program: "make".to_owned(),
        args,
        cwd: build_dir.clone(),
        env: with_wrapper_env(env_for(options, kind, false), &wrapper_env),
        log: build_log.clone(),
    })?;
    logs.push(build_log);

    let artifacts = discover_artifacts(&build_dir)?;
    let compile_commands = write_compile_commands(&compile_log, &build_dir)?;
    Ok(BuildPass {
        kind,
        build_dir,
        artifacts,
        compile_commands,
        logs,
    })
}

fn needs_autopoint(source_root: &Path) -> bool {
    ["configure.ac", "configure.in"]
        .iter()
        .filter_map(|name| fs::read_to_string(source_root.join(name)).ok())
        .any(|text| {
            text.contains("AM_GNU_GETTEXT")
                || text.contains("AM_PO_SUBDIRS")
                || text.contains("AM_ICONV")
        })
}

fn tool_exists(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn prepare_compile_wrappers(
    build_dir: &Path,
    kind: BuildPassKind,
) -> Result<(PathBuf, Vec<(String, String)>), BuildError> {
    let config = compile_config(kind, &[]);
    let wrapper_dir = build_dir.join("redzone-wrappers");
    fs::create_dir_all(&wrapper_dir).map_err(|source| {
        BuildError::io("create compiler wrapper directory", &wrapper_dir, source)
    })?;
    let cc = wrapper_dir.join("cc");
    let cxx = wrapper_dir.join("cxx");
    let log = wrapper_dir.join("compile-log.bin");
    write_wrapper(&cc, "REDZONE_REAL_CC")?;
    write_wrapper(&cxx, "REDZONE_REAL_CXX")?;
    let env = vec![
        ("CC".to_owned(), cc.display().to_string()),
        ("CXX".to_owned(), cxx.display().to_string()),
        ("REDZONE_REAL_CC".to_owned(), config.cc.to_owned()),
        ("REDZONE_REAL_CXX".to_owned(), config.cxx.to_owned()),
        ("REDZONE_COMPILE_LOG".to_owned(), log.display().to_string()),
    ];
    Ok((log, env))
}

fn write_wrapper(path: &Path, real_env: &str) -> Result<(), BuildError> {
    let script = format!(
        "#!/bin/sh\nprintf '%s\\0' \"$PWD\" \"${real_env}\" \"$@\" >> \"$REDZONE_COMPILE_LOG\"\nprintf '\\0' >> \"$REDZONE_COMPILE_LOG\"\nexec \"${real_env}\" \"$@\"\n"
    );
    fs::write(path, script)
        .map_err(|source| BuildError::io("write compiler wrapper", path, source))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|source| BuildError::io("mark compiler wrapper executable", path, source))?;
    }
    Ok(())
}

fn with_wrapper_env(
    mut env: Vec<(String, String)>,
    wrapper: &[(String, String)],
) -> Vec<(String, String)> {
    for (key, value) in wrapper {
        if let Some(existing) = env.iter_mut().find(|(existing, _)| existing == key) {
            existing.1.clone_from(value);
        } else {
            env.push((key.clone(), value.clone()));
        }
    }
    env
}

#[derive(serde::Serialize)]
struct CompileCommand {
    directory: String,
    file: String,
    arguments: Vec<String>,
}

fn write_compile_commands(log: &Path, build_dir: &Path) -> Result<Option<PathBuf>, BuildError> {
    if !log.is_file() {
        return Ok(None);
    }
    let bytes =
        fs::read(log).map_err(|source| BuildError::io("read compiler wrapper log", log, source))?;
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    for field in bytes.split(|byte| *byte == 0) {
        if field.is_empty() {
            if !record.is_empty() {
                records.push(record);
                record = Vec::new();
            }
            continue;
        }
        record.push(String::from_utf8_lossy(field).into_owned());
    }
    if !record.is_empty() {
        records.push(record);
    }
    let mut commands = Vec::new();
    for record in records {
        let Some((cwd, rest)) = record.split_first() else {
            continue;
        };
        let Some((compiler, args)) = rest.split_first() else {
            continue;
        };
        if !args.iter().any(|arg| arg == "-c") {
            continue;
        }
        let Some(file) = args.iter().find(|arg| {
            let lower = arg.to_ascii_lowercase();
            [".c", ".cc", ".cpp", ".cxx", ".c++"]
                .iter()
                .any(|extension| lower.ends_with(extension))
        }) else {
            continue;
        };
        let base = std::path::Path::new(file)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if base.starts_with("conftest.") {
            continue;
        }
        let candidate = std::path::Path::new(file);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            std::path::Path::new(cwd).join(candidate)
        };
        if !resolved.is_file() {
            continue;
        }
        let mut arguments = Vec::with_capacity(args.len() + 1);
        arguments.push(compiler.clone());
        arguments.extend(args.iter().cloned());
        commands.push(CompileCommand {
            directory: cwd.clone(),
            file: file.clone(),
            arguments,
        });
    }
    if commands.is_empty() {
        return Ok(None);
    }
    let path = build_dir.join("compile_commands.json");
    let json =
        serde_json::to_string_pretty(&commands).map_err(|error| BuildError::InvalidOptions {
            reason: format!("could not serialize compile_commands.json: {error}"),
        })?;
    fs::write(&path, json)
        .map_err(|source| BuildError::io("write compile_commands.json", &path, source))?;
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gettext_requirement_from_configure_ac() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("configure.ac"),
            "AC_INIT([x], [1])\nAM_GNU_GETTEXT([external])\n",
        )
        .unwrap();
        assert!(needs_autopoint(root.path()));
    }

    #[test]
    fn plain_autotools_does_not_require_autopoint() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("configure.ac"),
            "AC_INIT([x], [1])\nAC_PROG_CC\n",
        )
        .unwrap();
        assert!(!needs_autopoint(root.path()));
    }

    #[test]
    fn compile_commands_skip_configure_probes() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("real.c"), "int real;\n").unwrap();
        fs::write(root.path().join("conftest.c"), "int probe;\n").unwrap();
        let log = root.path().join("compile.log");
        let mut bytes = Vec::new();
        for file in ["conftest.c", "real.c", "missing.c"] {
            for field in [
                root.path().to_str().unwrap(),
                "clang",
                "-c",
                file,
                "-o",
                "out.o",
            ] {
                bytes.extend_from_slice(field.as_bytes());
                bytes.push(0);
            }
            bytes.push(0);
        }
        fs::write(&log, bytes).unwrap();

        let path = write_compile_commands(&log, root.path()).unwrap().unwrap();
        let text = fs::read_to_string(path).unwrap();

        assert!(text.contains("real.c"));
        assert!(!text.contains("conftest.c"));
        assert!(!text.contains("missing.c"));
    }
}
