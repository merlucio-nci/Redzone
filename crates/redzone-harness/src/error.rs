use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    NoEntryPoint,

    UnsupportedShape,

    UnsizedTextParam,

    NoProducer,

    ProducerNeedsInput,

    NoConsumer,

    CallbackSignatureUnsupported,

    NotInPublicHeader,

    CorpusNeverBound,

    ExecutionOracle,

    StderrOracle,

    DivergenceOracle,

    NoveltyOracle,

    CompileFailed,
}

impl Rejection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoEntryPoint => "NoEntryPoint",
            Self::UnsupportedShape => "UnsupportedShape",
            Self::UnsizedTextParam => "UnsizedTextParam",
            Self::NoProducer => "NoProducer",
            Self::ProducerNeedsInput => "ProducerNeedsInput",
            Self::NoConsumer => "NoConsumer",
            Self::CallbackSignatureUnsupported => "CallbackSignatureUnsupported",
            Self::NotInPublicHeader => "NotInPublicHeader",
            Self::CorpusNeverBound => "CorpusNeverBound",
            Self::ExecutionOracle => "ExecutionOracle",
            Self::StderrOracle => "StderrOracle",
            Self::DivergenceOracle => "DivergenceOracle",
            Self::NoveltyOracle => "NoveltyOracle",
            Self::CompileFailed => "CompileFailed",
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HarnessError {
    #[error("harness refused: {rejection:?}")]
    Refused { rejection: Rejection },

    #[error("failed to {action} `{path}`: {source}. Check the path and permissions.")]
    Io {
        action: &'static str,

        path: PathBuf,

        #[source]
        source: io::Error,
    },

    #[error("required tool `{tool}` was not found. Install it and retry.")]
    ToolMissing { tool: String },

    #[error("harness compilation failed: {stderr}")]
    Compile { stderr: String, log: PathBuf },

    #[error("oracle `{oracle}` could not run: {detail}. Check the target, seeds, and afl-showmap.")]
    Oracle { oracle: String, detail: String },

    #[error("LLM booster failed: {source}. Check the endpoint, model, and local service.")]
    Llm {
        #[from]
        source: redzone_llm::LlmError,
    },

    #[error("unsupported harness input: {detail}")]
    Unsupported { detail: String },
}

impl HarnessError {
    pub(crate) fn io(action: &'static str, path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}
