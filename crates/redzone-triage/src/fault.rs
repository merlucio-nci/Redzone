use redzone_core::SanitizerReport;
use serde::{Deserialize, Serialize};

pub const NEAR_NULL_LIMIT: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultAddress {
    NearNull(u64),

    Wild(u64),

    Unknown,
}

impl FaultAddress {
    #[must_use]
    pub const fn from_address(address: Option<u64>) -> Self {
        match address {
            Some(offset) if offset < NEAR_NULL_LIMIT => Self::NearNull(offset),
            Some(address) => Self::Wild(address),
            None => Self::Unknown,
        }
    }

    #[must_use]
    pub fn from_report(report: &SanitizerReport) -> Self {
        Self::from_address(report.fault_address)
    }

    #[must_use]
    pub const fn is_near_null(self) -> bool {
        matches!(self, Self::NearNull(_))
    }

    #[must_use]
    pub const fn offset(self) -> Option<u64> {
        match self {
            Self::NearNull(offset) => Some(offset),
            Self::Wild(_) | Self::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn near_null_boundary_is_32_kib() {
        assert_eq!(NEAR_NULL_LIMIT, 0x8000);
        assert_eq!(
            FaultAddress::from_address(Some(0)),
            FaultAddress::NearNull(0)
        );
        assert_eq!(
            FaultAddress::from_address(Some(0x7fff)),
            FaultAddress::NearNull(0x7fff)
        );
        assert_eq!(
            FaultAddress::from_address(Some(0x8000)),
            FaultAddress::Wild(0x8000)
        );
        assert_eq!(
            FaultAddress::from_address(Some(0xdead_beef)),
            FaultAddress::Wild(0xdead_beef)
        );
        assert_eq!(FaultAddress::from_address(None), FaultAddress::Unknown);
    }

    #[test]
    fn offsets_are_only_available_for_near_null() {
        assert_eq!(FaultAddress::NearNull(0x10).offset(), Some(0x10));
        assert_eq!(FaultAddress::Wild(0x10000).offset(), None);
        assert_eq!(FaultAddress::Unknown.offset(), None);
        assert!(FaultAddress::NearNull(0x10).is_near_null());
        assert!(!FaultAddress::Wild(0x10000).is_near_null());
    }
}
