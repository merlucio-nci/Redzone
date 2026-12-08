use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildError {
    #[error("failed to {action} `{path}`: {source}. Check the path and permissions.")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error("invalid build options: {reason}. Fix the options and retry.")]
    InvalidOptions { reason: String },

    #[error(
        "build system `{system}` is not supported by the ladder. Detect the build system again or \
         choose cmake/autotools/meson/make."
    )]
    UnknownBuildSystem { system: String },

    #[error(
        "required tool `{tool}` was not found. Install the toolchain before running this build."
    )]
    ToolMissing { tool: String },

    #[error(
        "step `{step}` failed with {status}. See the log at `{log}` for the exact compiler or \
         build-system output."
    )]
    CommandFailed {
        step: String,

        status: String,

        log: PathBuf,
    },

    #[error(
        "autotools source `{path}` requires gettext/autopoint, but `autopoint` was not found. Install gettext or pre-generate configure, then retry."
    )]
    MissingAutopoint { path: PathBuf },

    #[error(
        "autotools build requested for `{path}`, but no `configure`, `configure.ac`, or \
         `configure.in` was found. Run `autoreconf -fi` in the source tree first."
    )]
    MissingConfigure { path: PathBuf },

    #[error(
        "make build requested for `{path}`, but no Makefile/GNUmakefile was found. Choose another \
         build system or add a Makefile."
    )]
    MissingMakefile { path: PathBuf },
}

impl BuildError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
