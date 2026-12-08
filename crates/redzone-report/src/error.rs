use std::io;
use std::path::{Path, PathBuf};

use redzone_core::CrashId;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ReportError {
    #[error(
        "cannot draft an advisory for an empty crash group. Select a campaign with at least one \
         harvested crash."
    )]
    EmptyGroup,

    #[error(
        "crash {crash_id} has no stack hash, so it cannot be bundled with a bug group. Review this \
         crash individually with `redzone crashes`."
    )]
    UnkeyedCrash { crash_id: CrashId },

    #[error(
        "`{tool}` failed: {reason}. Install the tool, check the target path, and run the scan \
         again."
    )]
    ToolFailed { tool: &'static str, reason: String },

    #[error(
        "failed to {action} `{path}`: {source}. Check that the output directory exists and is \
         writable."
    )]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error("failed to serialize advisory data: {source}. This is a bug in redzone-report.")]
    Json {
        #[from]
        source: serde_json::Error,
    },
}

impl ReportError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
