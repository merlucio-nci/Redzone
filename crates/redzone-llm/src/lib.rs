#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod client;
pub mod error;
pub mod prompt;

pub use client::{LlmApiKind, LlmClient, LlmConfig, LlmStatus, Proposal};
pub use error::LlmError;
pub use prompt::{
    DOCTRINE, agent_harness_prompt, environment_prompt, extract_code, harness_fix_prompt,
    harness_fix_source_prompt,
};
