use std::fs;

use crate::autotools;
use crate::cmake;
use crate::command::ensure_tool;
use crate::error::BuildError;
use crate::flags::{AFL_CC, AFL_CXX, validate_sanitize_exclusions};
use crate::make;
use crate::manifest::{sanitize_auto_dictionary, write_manifest};
use crate::meson;
use crate::options::{BuildOptions, BuildPass, BuildPassKind, BuildResult};
use redzone_ingest::BuildSystem;

pub fn build(options: &BuildOptions) -> Result<BuildResult, BuildError> {
    if options.jobs == 0 {
        return Err(BuildError::InvalidOptions {
            reason: "jobs must be greater than zero".to_owned(),
        });
    }
    if !options.source_root.is_dir() {
        return Err(BuildError::InvalidOptions {
            reason: format!(
                "source root `{}` is not a directory",
                options.source_root.display()
            ),
        });
    }
    validate_sanitize_exclusions(&options.sanitize_exclusions)?;
    fs::create_dir_all(&options.work_dir).map_err(|source| {
        BuildError::io("create build work directory", &options.work_dir, source)
    })?;
    ensure_tool(AFL_CC)?;
    ensure_tool(AFL_CXX)?;
    if options.with_native {
        ensure_tool("clang")?;
        ensure_tool("clang++")?;
    }

    let asan = build_pass(options, BuildPassKind::Asan)?;
    let auto_dictionary = if options.auto_dict {
        sanitize_auto_dictionary(&options.work_dir.join("auto.dict"))?
    } else {
        None
    };
    let cmplog = build_pass(options, BuildPassKind::Cmplog)?;
    let native = if options.with_native {
        Some(build_pass(options, BuildPassKind::Native)?)
    } else {
        None
    };
    let manifest_path = write_manifest(options, &asan, &cmplog, native.as_ref(), auto_dictionary)?;

    Ok(BuildResult {
        source_root: options.source_root.clone(),
        work_dir: options.work_dir.clone(),
        build_system: options.build_system,
        asan,
        cmplog,
        native,
        manifest_path,
    })
}

fn build_pass(options: &BuildOptions, kind: BuildPassKind) -> Result<BuildPass, BuildError> {
    match options.build_system {
        BuildSystem::Cmake => cmake::build(options, kind),
        BuildSystem::Autotools => autotools::build(options, kind),
        BuildSystem::Meson => meson::build(options, kind),
        BuildSystem::Make => make::build(options, kind),
        BuildSystem::Unknown => Err(BuildError::UnknownBuildSystem {
            system: "unknown".to_owned(),
        }),
    }
}
