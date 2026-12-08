use std::fmt;

use serde::{Deserialize, Serialize};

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

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    OobWrite,

    OobReadInfoLeak,

    UafWrite,

    UafReadInfoLeak,

    DoubleFree,

    InvalidFree,

    NullDeref,

    WildPointerAccess,

    StackExhaustion,

    ResourceExhaustionOom,

    Hang,

    UndefinedBehavior,

    #[default]
    Unknown,
}

impl Primitive {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OobWrite => "oob_write",
            Self::OobReadInfoLeak => "oob_read_info_leak",
            Self::UafWrite => "uaf_write",
            Self::UafReadInfoLeak => "uaf_read_info_leak",
            Self::DoubleFree => "double_free",
            Self::InvalidFree => "invalid_free",
            Self::NullDeref => "null_deref",
            Self::WildPointerAccess => "wild_pointer_access",
            Self::StackExhaustion => "stack_exhaustion",
            Self::ResourceExhaustionOom => "resource_exhaustion_oom",
            Self::Hang => "hang",
            Self::UndefinedBehavior => "undefined_behavior",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Primitive {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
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

impl fmt::Display for DecidedBy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasrVerdict {
    pub severity: String,

    pub short_description: String,

    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub severity: Severity,

    pub decided_by: DecidedBy,

    pub short_description: String,

    pub reason: String,

    pub casr: Option<CasrVerdict>,

    #[serde(default)]
    pub primitive: Primitive,
}

impl Classification {
    #[must_use]
    pub const fn is_exploitable(&self) -> bool {
        matches!(
            self.severity,
            Severity::Exploitable | Severity::ProbablyExploitable
        )
    }

    #[must_use]
    pub const fn is_security_relevant(&self) -> bool {
        matches!(
            self.severity,
            Severity::Exploitable | Severity::ProbablyExploitable | Severity::InfoLeak
        )
    }
}
