use std::path::PathBuf;

use redzone_autopsy::BinaryHardening;
use redzone_core::CrashId;
use serde::{Deserialize, Serialize};

pub const POC_PREVIEW_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Exploitable,

    ProbablyExploitable,

    InfoLeak,

    NotExploitable,

    Undefined,

    Unknown,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exploitable => "exploitable",
            Self::ProbablyExploitable => "probably-exploitable",
            Self::InfoLeak => "info-leak",
            Self::NotExploitable => "not-exploitable",
            Self::Undefined => "undefined",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecidedBy {
    Casr,

    Redzone,
}

impl DecidedBy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Casr => "casr",
            Self::Redzone => "redzone",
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Field,

    Benchmark,

    Unknown,
}

impl Provenance {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Field => "field",
            Self::Benchmark => "benchmark",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeCode {
    NoCurveRecorded,

    ResumedCampaign,

    NoFuzzerStats,

    FindingsMissing,

    NoCrashes,

    UnkeyedCrashes,

    PersistentModeShadowed,
}

impl NoticeCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCurveRecorded => "NoCurveRecorded",
            Self::ResumedCampaign => "ResumedCampaign",
            Self::NoFuzzerStats => "NoFuzzerStats",
            Self::FindingsMissing => "FindingsMissing",
            Self::NoCrashes => "NoCrashes",
            Self::UnkeyedCrashes => "UnkeyedCrashes",
            Self::PersistentModeShadowed => "PersistentModeShadowed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub code: NoticeCode,

    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignView {
    pub id: i64,

    pub target: String,

    pub status: CampaignStatus,

    pub provenance: Provenance,

    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsView {
    pub execs_done: u64,

    pub edges_found: u64,

    pub saved_crashes: u64,

    pub saved_hangs: u64,

    pub execs_per_sec: f64,

    pub instances: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoveragePointView {
    pub relative_time: u64,

    pub edges_found: u64,

    pub total_execs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageView {
    pub instance: Option<String>,

    pub points: Vec<CoveragePointView>,

    pub latest_edges: Option<u64>,

    pub notice: Option<NoticeCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameView {
    pub function: String,

    pub file: Option<String>,

    pub line: Option<u32>,

    pub column: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationView {
    pub severity: Severity,

    pub decided_by: DecidedBy,

    pub short_description: String,

    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningView {
    pub binary_path: String,

    pub summary: String,

    pub pie: String,

    pub nx: String,

    pub stack_canary: String,

    pub relro: String,

    pub fortify: String,

    pub cet_ibt: String,

    pub cet_shstk: String,

    pub asan_instrumented: bool,

    pub host_aslr_level: Option<u8>,
}

impl From<&BinaryHardening> for HardeningView {
    fn from(hardening: &BinaryHardening) -> Self {
        Self {
            binary_path: hardening.binary_path.clone(),
            summary: hardening.summary(),
            pie: hardening.pie.as_str().to_owned(),
            nx: hardening.nx.as_str().to_owned(),
            stack_canary: hardening.stack_canary.as_str().to_owned(),
            relro: hardening.relro.as_str().to_owned(),
            fortify: hardening.fortify.as_str().to_owned(),
            cet_ibt: hardening.cet_ibt.as_str().to_owned(),
            cet_shstk: hardening.cet_shstk.as_str().to_owned(),
            asan_instrumented: hardening.asan_instrumented,
            host_aslr_level: hardening.host_aslr_level,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BugGroup {
    pub stack_hash: String,

    pub crash_ids: Vec<CrashId>,

    pub crash_count: usize,

    pub representative_id: CrashId,

    pub input_size: usize,

    pub poc_preview: Vec<u8>,

    pub summary: String,

    pub classification: ClassificationView,

    #[serde(default)]
    pub primitive: String,

    pub security_relevant: bool,

    pub security_reason: String,

    #[serde(default)]
    pub heap_summary: Option<String>,

    pub frames: Vec<FrameView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkeyedCrashView {
    pub crash_id: CrashId,

    pub input_size: usize,

    pub poc_preview: Vec<u8>,

    pub summary: String,

    pub classification: ClassificationView,

    #[serde(default)]
    pub primitive: String,

    pub security_relevant: bool,

    pub security_reason: String,

    #[serde(default)]
    pub heap_summary: Option<String>,

    pub frames: Vec<FrameView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub crashes: usize,

    pub groups: usize,

    pub unkeyed: usize,

    pub exploitable: usize,

    pub probably_exploitable: usize,

    pub info_leak: usize,

    pub not_exploitable: usize,

    pub undefined: usize,

    pub unknown: usize,

    pub security_relevant_groups: usize,

    pub latest_edges: Option<u64>,

    pub execs_done: u64,

    pub saved_crashes: u64,

    pub saved_hangs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub campaign: CampaignView,

    pub findings: PathBuf,

    pub stats: Option<StatsView>,

    pub coverage: CoverageView,

    pub groups: Vec<BugGroup>,

    pub unkeyed: Vec<UnkeyedCrashView>,

    pub notices: Vec<Notice>,

    pub totals: Totals,

    #[serde(default)]
    pub hardening: Option<HardeningView>,
}

impl Snapshot {
    #[must_use]
    pub fn has_crashes(&self) -> bool {
        !self.groups.is_empty() || !self.unkeyed.is_empty()
    }

    #[must_use]
    pub fn has_notice(&self, code: NoticeCode) -> bool {
        self.notices.iter().any(|notice| notice.code == code)
    }
}
