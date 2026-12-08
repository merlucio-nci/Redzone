#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod detect;
pub mod error;
pub mod model;
pub mod source;

pub use detect::detect_build_systems;
pub use error::IngestError;
pub use model::{BuildSystem, Detection, IngestOptions, IngestedSource, SourceSpec};
pub use source::ingest;
