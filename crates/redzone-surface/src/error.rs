use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SurfaceError {
    #[error("failed to {action} `{path}`: {source}. Check the path and permissions.")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error(
        "could not parse compile database `{path}`: {reason}. Regenerate it with redzone build."
    )]
    CompileDatabase { path: PathBuf, reason: String },

    #[error(
        "libclang could not parse `{path}`: {reason}. Check the compiler arguments and headers."
    )]
    Clang { path: PathBuf, reason: String },

    #[error("could not read git diff `{range}`: {reason}. Check the repository and range.")]
    GitDiff { range: String, reason: String },

    #[error(
        "no C/C++ source files were found under `{path}`. Point at a source tree or provide a \
         compile database."
    )]
    NoSourceFiles { path: PathBuf },

    #[error("invalid surface options: {reason}. Fix the options and retry.")]
    InvalidOptions { reason: String },
}

impl SurfaceError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
