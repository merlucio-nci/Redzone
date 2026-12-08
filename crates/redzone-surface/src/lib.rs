#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
mod callgraph;
mod compile_db;
mod complexity;
mod error;
mod extract;
mod git_diff;
mod headers;
mod model;
mod signature;
mod surface;
mod usage;

mod cache;

pub use callgraph::{CallGraph, TransitiveMetrics};
pub use error::SurfaceError;
pub use git_diff::GitDiff;
pub use headers::discover_public_headers;
pub use model::{
    AuxProducer, CallbackInfo, CallbackSignature, Cleanup, ConsumerInfo, DiagnosticView,
    EntryPoint, EntryShape, Param, ParamKind, Producer, RankEval, Refusal, SurfaceNotice,
    SurfaceNoticeCode, SurfaceOptions, SurfaceReport,
};
pub use surface::{analyze, evaluate_ranking};
pub use usage::{UsageExample, mine_usage_examples};
