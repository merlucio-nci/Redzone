#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod classify;
pub mod fault;
pub mod model;

pub use classify::{GroupAssessment, assess_group, classify, group_is_security_relevant};
pub use fault::{FaultAddress, NEAR_NULL_LIMIT};
pub use model::{CasrVerdict, Classification, DecidedBy, Primitive, Severity};
