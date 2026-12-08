use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TuiError {
    #[error("terminal I/O error: {source}. Check that stdout is a terminal and retry.")]
    Io {
        #[from]
        source: std::io::Error,
    },

    #[error("the snapshot lock was poisoned. Restart the view.")]
    Lock,

    #[error("terminal rendering failed unexpectedly")]
    Infallible,
}

impl From<std::convert::Infallible> for TuiError {
    fn from(_: std::convert::Infallible) -> Self {
        Self::Infallible
    }
}
