#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod dedup;
pub mod error;
pub mod hash;
pub mod model;
pub mod report;
pub mod store;

pub use dedup::{CrashGroup, GroupKey, group_crashes};
pub use error::CoreError;
pub use model::{Campaign, CampaignId, CampaignStatus, Crash, CrashId, TreeProvenance};
pub use report::{AccessKind, BugClass, Frame, SanitizerKind, SanitizerReport, ShadowByte};
pub use store::Store;
