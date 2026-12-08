use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AutopsyError {
    #[error("store error: {0}")]
    Store(String),

    #[error("replay error: {0}")]
    Fuzz(#[from] redzone_fuzz::FuzzError),

    #[error("path error: {path}: {reason}")]
    Path { path: PathBuf, reason: String },

    #[error("tool `{tool}` failed: {reason}")]
    Tool { tool: String, reason: String },

    #[error("I/O error while {action} {path}: {source}")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: std::io::Error,
    },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl AutopsyError {
    #[must_use]
    pub fn io(action: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            action,
            path: path.into(),
            source,
        }
    }

    #[must_use]
    pub fn path(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::Path {
            path: path.into(),
            reason: reason.into(),
        }
    }
}
