use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LlmError {
    #[error(
        "LLM endpoint `{endpoint}` is not loopback. Use http://127.0.0.1:11434, \
         http://localhost:11434, or http://[::1]:11434; cloud endpoints are refused."
    )]
    NonLoopbackEndpoint { endpoint: String },

    #[error("LLM endpoint `{endpoint}` is invalid: {reason}. Use an http://host:port URL.")]
    InvalidEndpoint { endpoint: String, reason: String },

    #[error(
        "`{label}` contains CR, LF, NUL, or another control character; header injection is refused."
    )]
    InvalidHeader { label: String },

    #[error(
        "the local Ollama service at `{endpoint}` is unavailable: {source}. Start `ollama serve` \
         and retry; redzone never falls back to a cloud model."
    )]
    Transport {
        endpoint: String,

        #[source]
        source: io::Error,
    },

    #[error("Ollama at `{endpoint}` returned HTTP {status}: {body}. Check the model and server.")]
    Http {
        endpoint: String,

        status: u16,

        body: String,
    },

    #[error("Ollama response from `{endpoint}` was invalid: {reason}. Check the Ollama version.")]
    Response { endpoint: String, reason: String },

    #[error(
        "model `{model}` is not installed in Ollama at `{endpoint}`. Run `ollama pull {model}` or \
         pass --model with an installed model."
    )]
    ModelMissing { endpoint: String, model: String },

    #[error("failed to read `{path}`: {source}. Check the path and permissions.")]
    Io {
        path: PathBuf,

        #[source]
        source: io::Error,
    },
}
