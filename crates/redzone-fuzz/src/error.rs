use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FuzzError {
    #[error("failed to {action} `{path}`: {source}. Check the path and permissions, then retry.")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error("`{tool}` failed: {reason}. Check the tool installation and the command inputs.")]
    ToolFailed { tool: &'static str, reason: String },

    #[error("invalid fuzzing options: {reason}. Fix the options and retry.")]
    InvalidOptions { reason: String },

    #[error(
        "the seed directory `{path}` is missing or empty. Add at least one valid seed before \
         starting a campaign."
    )]
    NoSeeds { path: PathBuf },

    #[error(
        "could not parse `{path}`: {reason}. The campaign may be incomplete; inspect the file."
    )]
    StatsParse { path: PathBuf, reason: String },

    #[error("could not parse `{path}`: {reason}. Check the AFL++ version and the file header.")]
    PlotParse { path: PathBuf, reason: String },

    #[error(
        "the fuzzing campaign failed: {reason}. Check the per-instance log in the findings directory."
    )]
    CampaignFailed { reason: String },

    #[error(
        "the minimized input changed the stack hash (original {original:?}, minimized \
         {minimized:?}). Keep the original reproducer and investigate manually."
    )]
    StackHashChanged {
        original: Option<String>,

        minimized: Option<String>,
    },

    #[error(
        "`{path}` did not produce a symbolized stack hash, so minimization cannot be verified. \
         Keep the original crash and inspect its report."
    )]
    StackHashMissing { path: PathBuf },

    #[error("could not register a signal handler: {source}. Check the process environment.")]
    Signal {
        #[source]
        source: io::Error,
    },

    #[error("benchmark error: {reason}. Fix the benchmark inputs and retry.")]
    Bench { reason: String },
}

impl FuzzError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
