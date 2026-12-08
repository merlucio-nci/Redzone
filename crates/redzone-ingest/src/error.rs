use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IngestError {
    #[error("local source `{path}` does not exist. Check the path or pass a Git URL.")]
    LocalPathMissing { path: PathBuf },

    #[error("`{path}` is not a directory. Point redzone at the source tree root.")]
    NotDirectory { path: PathBuf },

    #[error(
        "destination `{path}` already exists and is not empty. Choose a new work directory or \
         remove it first."
    )]
    DestinationExists { path: PathBuf },

    #[error("failed to {action} `{path}`: {source}. Check the path and permissions.")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error("`{tool}` failed: {reason}. Check the tool installation and the source URL.")]
    ToolFailed { tool: &'static str, reason: String },

    #[error("invalid source: {reason}. Fix the source and retry.")]
    InvalidSource { reason: String },
}

impl IngestError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
