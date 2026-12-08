use serde::{Deserialize, Serialize};

use crate::report::SanitizerReport;

pub type CampaignId = i64;

pub type CrashId = i64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeProvenance {
    Field,

    Benchmark,

    Unknown,
}

impl TreeProvenance {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Field => "field",
            Self::Benchmark => "benchmark",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn from_db(value: Option<&str>) -> Self {
        match value {
            Some("field") => Self::Field,
            Some("benchmark") => Self::Benchmark,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignStatus {
    Running,

    Completed,

    Stopped,

    Failed,

    Unknown,
}

impl CampaignStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn from_db(value: &str) -> Self {
        match value {
            "running" => Self::Running,
            "completed" => Self::Completed,
            "stopped" => Self::Stopped,
            "failed" => Self::Failed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Campaign {
    pub id: CampaignId,

    pub target: String,

    pub status: CampaignStatus,

    pub tree_provenance: TreeProvenance,

    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub id: CrashId,

    pub campaign_id: CampaignId,

    pub input: Vec<u8>,

    pub sanitizer_report: String,

    pub stack_hash: Option<String>,
}

impl Crash {
    #[must_use]
    pub fn report(&self) -> SanitizerReport {
        SanitizerReport::parse(&self.sanitizer_report)
    }
}
