#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod agent;
pub mod compile;
pub mod error;
pub mod model;
pub mod oracle;
pub mod search;
pub mod synth;

pub use agent::{
    AgentAttempt, AgentHarnessReport, AgentOptions, synthesize_with_llm, validate_candidate,
};
pub use compile::{HarnessCompileResult, compile_harness};
pub use error::{HarnessError, Rejection};
pub use model::{
    HarnessCompileOptions, HarnessOptions, HarnessSource, OracleOptions, OracleResult, SeedState,
    SeedStatus, Verification,
};
pub use oracle::{verify_binary, verify_source};
pub use search::{select_entry, select_entry_for_agent};
pub use synth::synthesize;
