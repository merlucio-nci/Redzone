use redzone_core::{AccessKind, BugClass, SanitizerReport};
use redzone_triage::FaultAddress;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cwe {
    pub id: u32,

    pub title: String,
}

impl Cwe {
    fn new(id: u32, title: &str) -> Self {
        Self {
            id,
            title: title.to_owned(),
        }
    }

    #[must_use]
    pub fn id_string(&self) -> String {
        format!("CWE-{}", self.id)
    }
}

#[must_use]
pub fn cwe_for_report(report: &SanitizerReport) -> Option<Cwe> {
    match &report.class {
        BugClass::HeapBufferOverflow(access)
        | BugClass::StackBufferOverflow(access)
        | BugClass::GlobalBufferOverflow(access)
        | BugClass::DynamicStackBufferOverflow(access)
        | BugClass::ContainerOverflow(access) => Some(buffer_overflow_cwe(*access)),
        BugClass::UseAfterFree(_) => Some(Cwe::new(416, "Use After Free")),
        BugClass::DoubleFree => Some(Cwe::new(415, "Double Free")),
        BugClass::IntegerOverflow => Some(Cwe::new(190, "Integer Overflow or Wraparound")),
        BugClass::NullPointerDereference => Some(Cwe::new(476, "NULL Pointer Dereference")),
        BugClass::Segv(_) => {
            if matches!(FaultAddress::from_report(report), FaultAddress::NearNull(_)) {
                Some(Cwe::new(476, "NULL Pointer Dereference"))
            } else {
                None
            }
        }
        BugClass::DivisionByZero => Some(Cwe::new(369, "Divide By Zero")),
        BugClass::InvalidFree => Some(Cwe::new(590, "Free of Memory not on the Heap")),
        BugClass::OutOfMemory | BugClass::AllocationSizeTooBig => {
            Some(Cwe::new(789, "Memory Allocation with Excessive Size Value"))
        }
        BugClass::Leak => Some(Cwe::new(
            401,
            "Missing Release of Memory after Effective Lifetime",
        )),
        BugClass::StackUseAfterReturn(_)
        | BugClass::StackUseAfterScope(_)
        | BugClass::StackOverflow
        | BugClass::ShiftOverflow
        | BugClass::MisalignedPointer
        | BugClass::OutOfBounds
        | BugClass::DeadlySignal(_)
        | BugClass::Timeout
        | BugClass::Other(_) => None,
    }
}

fn buffer_overflow_cwe(access: AccessKind) -> Cwe {
    match access {
        AccessKind::Read => Cwe::new(125, "Out-of-bounds Read"),
        AccessKind::Write => Cwe::new(787, "Out-of-bounds Write"),
        AccessKind::Execute | AccessKind::Unknown => Cwe::new(
            119,
            "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    const OOB_READ: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_read.txt"
    ));
    const UAF: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_uaf.txt"
    ));
    const DOUBLE_FREE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_double_free.txt"
    ));
    const NULL_DEREF: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_null_deref.txt"
    ));
    const WILD_PTR: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_wild_ptr.txt"
    ));
    const UBSAN: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/ubsan_overflow.txt"
    ));

    fn cwe(raw: &str) -> Option<Cwe> {
        cwe_for_report(&SanitizerReport::parse(raw))
    }

    #[test]
    fn required_cwe_mappings() {
        assert_eq!(cwe(OOB_WRITE).unwrap().id, 787);
        assert_eq!(cwe(OOB_READ).unwrap().id, 125);
        assert_eq!(cwe(UAF).unwrap().id, 416);
        assert_eq!(cwe(DOUBLE_FREE).unwrap().id, 415);
        assert_eq!(cwe(UBSAN).unwrap().id, 190);
        assert_eq!(
            cwe(
                "==1==ERROR: AddressSanitizer: allocator is out of memory trying to allocate 1 byte\n"
            )
            .unwrap()
            .id,
            789
        );
        assert_eq!(
            cwe(
                "==1==ERROR: AddressSanitizer: requested allocation size 0xffff exceeds maximum supported size of 0x100\n"
            )
            .unwrap()
            .id,
            789
        );
    }

    #[test]
    fn near_null_segv_maps_to_null_dereference_but_wild_does_not() {
        assert_eq!(cwe(NULL_DEREF).unwrap().id, 476);
        assert!(cwe(WILD_PTR).is_none());
    }

    #[test]
    fn unknown_input_has_no_cwe() {
        assert!(cwe("not a sanitizer report").is_none());
    }

    #[test]
    fn cwe_id_string_is_stable() {
        assert_eq!(Cwe::new(787, "x").id_string(), "CWE-787");
    }
}
