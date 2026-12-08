use libcasr::asan::AsanContext;
use libcasr::severity::Severity as CasrSeverity;
use redzone_core::{AccessKind, BugClass, SanitizerKind, SanitizerReport};
use serde::{Deserialize, Serialize};

use crate::fault::FaultAddress;
use crate::model::{CasrVerdict, Classification, DecidedBy, Primitive, Severity};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAssessment {
    pub security_relevant: bool,

    pub decided_by: DecidedBy,

    pub reason: String,

    pub fault_addresses: Vec<FaultAddress>,
}

#[must_use]
pub fn classify(report: &SanitizerReport) -> Classification {
    if report.kind == SanitizerKind::Undefined {
        return Classification {
            severity: Severity::Undefined,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: "UndefinedBehaviorSanitizer finding; classified directly as Undefined without \
                     CASR."
                .to_owned(),
            casr: None,
            primitive: primitive_for(report),
        };
    }

    match casr_verdict(report) {
        Ok(verdict) => apply_casr_policy(report, verdict),
        Err(error) => classify_without_casr(report, &error),
    }
}

#[must_use]
pub fn primitive_for(report: &SanitizerReport) -> Primitive {
    match &report.class {
        BugClass::HeapBufferOverflow(access)
        | BugClass::StackBufferOverflow(access)
        | BugClass::GlobalBufferOverflow(access)
        | BugClass::DynamicStackBufferOverflow(access)
        | BugClass::ContainerOverflow(access) => overflow_primitive(*access),
        BugClass::UseAfterFree(access)
        | BugClass::StackUseAfterReturn(access)
        | BugClass::StackUseAfterScope(access) => use_after_free_primitive(*access),
        BugClass::DoubleFree => Primitive::DoubleFree,
        BugClass::InvalidFree => Primitive::InvalidFree,
        BugClass::Segv(_) => match FaultAddress::from_report(report) {
            FaultAddress::NearNull(_) => Primitive::NullDeref,
            FaultAddress::Wild(_) => Primitive::WildPointerAccess,
            FaultAddress::Unknown => Primitive::Unknown,
        },
        BugClass::StackOverflow => Primitive::StackExhaustion,
        BugClass::OutOfMemory | BugClass::AllocationSizeTooBig => Primitive::ResourceExhaustionOom,
        BugClass::Timeout => Primitive::Hang,
        BugClass::IntegerOverflow
        | BugClass::ShiftOverflow
        | BugClass::DivisionByZero
        | BugClass::MisalignedPointer
        | BugClass::OutOfBounds => Primitive::UndefinedBehavior,
        BugClass::NullPointerDereference => Primitive::NullDeref,
        BugClass::Leak | BugClass::DeadlySignal(_) | BugClass::Other(_) => Primitive::Unknown,
    }
}

fn overflow_primitive(access: AccessKind) -> Primitive {
    match access {
        AccessKind::Write => Primitive::OobWrite,
        AccessKind::Read => Primitive::OobReadInfoLeak,
        AccessKind::Execute | AccessKind::Unknown => Primitive::Unknown,
    }
}

fn use_after_free_primitive(access: AccessKind) -> Primitive {
    match access {
        AccessKind::Write => Primitive::UafWrite,
        AccessKind::Read => Primitive::UafReadInfoLeak,
        AccessKind::Execute | AccessKind::Unknown => Primitive::Unknown,
    }
}

#[must_use]
pub fn assess_group(reports: &[&SanitizerReport]) -> GroupAssessment {
    if reports.is_empty() {
        return GroupAssessment {
            security_relevant: false,
            decided_by: DecidedBy::Redzone,
            reason: "empty crash group; nothing to assess".to_owned(),
            fault_addresses: Vec::new(),
        };
    }

    let fault_addresses: Vec<FaultAddress> = reports
        .iter()
        .map(|report| FaultAddress::from_report(report))
        .collect();

    if !reports.iter().all(|report| {
        report.kind == SanitizerKind::Address && matches!(report.class, BugClass::Segv(_))
    }) {
        return GroupAssessment {
            security_relevant: true,
            decided_by: DecidedBy::Redzone,
            reason: "group contains a non-ASAN-SEGV crash class; the near-null exception does not \
                     apply"
                .to_owned(),
            fault_addresses,
        };
    }

    let mut offsets = Vec::with_capacity(fault_addresses.len());
    for fault in &fault_addresses {
        match fault {
            FaultAddress::NearNull(offset) => offsets.push(*offset),
            FaultAddress::Wild(address) => {
                return GroupAssessment {
                    security_relevant: true,
                    decided_by: DecidedBy::Redzone,
                    reason: format!(
                        "group contains a wild fault address 0x{address:x}; treat as security \
                         relevant"
                    ),
                    fault_addresses,
                };
            }
            FaultAddress::Unknown => {
                return GroupAssessment {
                    security_relevant: true,
                    decided_by: DecidedBy::Redzone,
                    reason: "group contains a crash with no parsed fault address; a consistent \
                             null dereference cannot be proven"
                        .to_owned(),
                    fault_addresses,
                };
            }
        }
    }

    let Some(first_offset) = offsets.first() else {
        return GroupAssessment {
            security_relevant: true,
            decided_by: DecidedBy::Redzone,
            reason: "group has no near-null offsets to compare".to_owned(),
            fault_addresses,
        };
    };
    let consistent = offsets.iter().all(|offset| offset == first_offset);

    if consistent {
        GroupAssessment {
            security_relevant: false,
            decided_by: DecidedBy::Redzone,
            reason: format!(
                "all {} crashes fault at the same near-null offset 0x{first_offset:x}; consistent \
                 null dereference",
                offsets.len()
            ),
            fault_addresses,
        }
    } else {
        GroupAssessment {
            security_relevant: true,
            decided_by: DecidedBy::Redzone,
            reason: format!(
                "crashes fault at different near-null offsets {offsets:?}; the offset is \
                 attacker-influenced"
            ),
            fault_addresses,
        }
    }
}

#[must_use]
pub fn group_is_security_relevant(reports: &[&SanitizerReport]) -> bool {
    assess_group(reports).security_relevant
}

fn apply_casr_policy(report: &SanitizerReport, verdict: CasrVerdict) -> Classification {
    let mut severity = map_casr_severity(&verdict.severity);
    let mut decided_by = DecidedBy::Casr;
    let mut reason = format!(
        "libcasr classified this report as {} ({}).",
        verdict.severity, verdict.short_description
    );

    match &report.class {
        BugClass::OutOfMemory | BugClass::AllocationSizeTooBig => {
            severity = Severity::NotExploitable;
            decided_by = DecidedBy::Redzone;
            reason = format!(
                "allocation exhaustion is a denial-of-service condition without memory \
                 corruption; redzone overrides libcasr's {}.",
                verdict.severity
            );
        }
        BugClass::DoubleFree => {
            severity = Severity::ProbablyExploitable;
            decided_by = DecidedBy::Redzone;
            reason = format!(
                "double-free is upgraded to ProbablyExploitable by redzone policy (libcasr: {}).",
                verdict.severity
            );
        }
        BugClass::InvalidFree => {
            if severity != Severity::Exploitable {
                severity = Severity::ProbablyExploitable;
                decided_by = DecidedBy::Redzone;
                reason = format!(
                    "invalid-free is upgraded to at least ProbablyExploitable by redzone policy \
                     (libcasr: {}).",
                    verdict.severity
                );
            }
        }
        BugClass::HeapBufferOverflow(AccessKind::Write)
        | BugClass::StackBufferOverflow(AccessKind::Write)
        | BugClass::DynamicStackBufferOverflow(AccessKind::Write)
        | BugClass::ContainerOverflow(AccessKind::Write)
        | BugClass::UseAfterFree(AccessKind::Write)
        | BugClass::StackUseAfterReturn(AccessKind::Write)
        | BugClass::StackUseAfterScope(AccessKind::Write) => {
            if severity != Severity::Exploitable {
                severity = Severity::Exploitable;
                decided_by = DecidedBy::Redzone;
                reason = format!(
                    "a demonstrated out-of-bounds or use-after-free WRITE must be Exploitable; \
                     redzone overrides libcasr's {}.",
                    verdict.severity
                );
            }
        }
        BugClass::HeapBufferOverflow(AccessKind::Read)
        | BugClass::StackBufferOverflow(AccessKind::Read)
        | BugClass::GlobalBufferOverflow(AccessKind::Read)
        | BugClass::DynamicStackBufferOverflow(AccessKind::Read)
        | BugClass::ContainerOverflow(AccessKind::Read)
        | BugClass::UseAfterFree(AccessKind::Read)
        | BugClass::StackUseAfterReturn(AccessKind::Read)
        | BugClass::StackUseAfterScope(AccessKind::Read) => {
            if severity != Severity::InfoLeak {
                severity = Severity::InfoLeak;
                decided_by = DecidedBy::Redzone;
                reason = format!(
                    "an out-of-bounds or use-after-free READ can disclose memory and enable ASLR \
                     bypass, but no write primitive is demonstrated; classified as InfoLeak \
                     instead of libcasr's {}.",
                    verdict.severity
                );
            }
        }
        _ => {}
    }

    Classification {
        severity,
        decided_by,
        short_description: verdict.short_description.clone(),
        reason,
        casr: Some(verdict),
        primitive: primitive_for(report),
    }
}

fn classify_without_casr(report: &SanitizerReport, error: &str) -> Classification {
    let primitive = primitive_for(report);
    match &report.class {
        BugClass::OutOfMemory | BugClass::AllocationSizeTooBig => Classification {
            severity: Severity::NotExploitable,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: format!(
                "allocation exhaustion policy applied without CASR because CASR could not \
                 classify the report: {error}"
            ),
            casr: None,
            primitive,
        },
        BugClass::DoubleFree => Classification {
            severity: Severity::ProbablyExploitable,
            decided_by: DecidedBy::Redzone,
            short_description: "double-free".to_owned(),
            reason: format!(
                "double-free policy applied without CASR because CASR could not classify the \
                 report: {error}"
            ),
            casr: None,
            primitive,
        },
        BugClass::InvalidFree => Classification {
            severity: Severity::ProbablyExploitable,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: format!(
                "invalid-free policy applied without CASR because CASR could not classify the \
                 report: {error}"
            ),
            casr: None,
            primitive,
        },
        BugClass::HeapBufferOverflow(AccessKind::Write)
        | BugClass::StackBufferOverflow(AccessKind::Write)
        | BugClass::DynamicStackBufferOverflow(AccessKind::Write)
        | BugClass::ContainerOverflow(AccessKind::Write)
        | BugClass::UseAfterFree(AccessKind::Write)
        | BugClass::StackUseAfterReturn(AccessKind::Write)
        | BugClass::StackUseAfterScope(AccessKind::Write) => Classification {
            severity: Severity::Exploitable,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: format!(
                "out-of-bounds or use-after-free WRITE policy applied without CASR because CASR \
                 could not classify the report: {error}"
            ),
            casr: None,
            primitive,
        },
        BugClass::HeapBufferOverflow(AccessKind::Read)
        | BugClass::StackBufferOverflow(AccessKind::Read)
        | BugClass::GlobalBufferOverflow(AccessKind::Read)
        | BugClass::DynamicStackBufferOverflow(AccessKind::Read)
        | BugClass::ContainerOverflow(AccessKind::Read)
        | BugClass::UseAfterFree(AccessKind::Read)
        | BugClass::StackUseAfterReturn(AccessKind::Read)
        | BugClass::StackUseAfterScope(AccessKind::Read) => Classification {
            severity: Severity::InfoLeak,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: format!(
                "out-of-bounds or use-after-free READ policy applied without CASR because CASR \
                 could not classify the report: {error}. The read can disclose memory but no \
                 write primitive is demonstrated."
            ),
            casr: None,
            primitive,
        },
        _ => Classification {
            severity: Severity::Unknown,
            decided_by: DecidedBy::Redzone,
            short_description: report.class.to_string(),
            reason: format!(
                "libcasr could not classify this report: {error}. Review the raw report manually."
            ),
            casr: None,
            primitive,
        },
    }
}

fn map_casr_severity(severity: &str) -> Severity {
    match severity {
        "EXPLOITABLE" => Severity::Exploitable,
        "PROBABLY_EXPLOITABLE" => Severity::ProbablyExploitable,
        "NOT_EXPLOITABLE" => Severity::NotExploitable,

        _ => Severity::Unknown,
    }
}

fn casr_verdict(report: &SanitizerReport) -> Result<CasrVerdict, String> {
    let context = AsanContext(casr_lines(report));
    let execution_class = context.severity().map_err(|error| error.to_string())?;
    Ok(CasrVerdict {
        severity: execution_class.severity,
        short_description: execution_class.short_description,
        description: execution_class.description,
    })
}

fn casr_lines(report: &SanitizerReport) -> Vec<String> {
    let lines: Vec<&str> = report.raw.lines().collect();
    let error_index = lines.iter().position(|line| {
        line.contains("ERROR: AddressSanitizer:")
            || line.contains("ERROR: LeakSanitizer:")
            || line.contains("ERROR: MemorySanitizer:")
    });
    let access_index = lines.iter().position(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("WRITE of size")
            || trimmed.starts_with("READ of size")
            || trimmed.contains("The signal is caused by a ")
    });

    let Some(error_index) = error_index else {
        return lines.iter().map(|line| (*line).to_owned()).collect();
    };

    let mut ordered = Vec::with_capacity(lines.len() + 1);
    ordered.push(lines[error_index].to_owned());
    if let Some(access_index) = access_index
        && access_index != error_index
    {
        ordered.push(lines[access_index].to_owned());
    }
    for (index, line) in lines.iter().enumerate() {
        if index == error_index || Some(index) == access_index {
            continue;
        }
        ordered.push((*line).to_owned());
    }
    ordered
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

    fn parse(raw: &str) -> SanitizerReport {
        SanitizerReport::parse(raw)
    }

    fn null_report(offset: u64) -> SanitizerReport {
        let mut report = parse(NULL_DEREF);
        report.fault_address = Some(offset);
        report
    }

    #[test]
    fn ubsan_is_classified_directly_without_casr() {
        let classification = classify(&parse(UBSAN));
        assert_eq!(classification.severity, Severity::Undefined);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.casr.is_none());
        assert!(!classification.is_exploitable());
    }

    #[test]
    fn heap_overflow_write_is_exploitable() {
        let classification = classify(&parse(OOB_WRITE));
        assert_eq!(classification.severity, Severity::Exploitable);
        assert!(classification.is_exploitable());
        assert!(classification.is_security_relevant());
        assert_eq!(classification.primitive, Primitive::OobWrite);
        assert!(classification.casr.is_some());
        assert_eq!(classification.decided_by, DecidedBy::Casr);
    }

    #[test]
    fn heap_overflow_read_is_an_info_leak() {
        let classification = classify(&parse(OOB_READ));
        assert_eq!(classification.severity, Severity::InfoLeak);
        assert!(!classification.is_exploitable());
        assert!(classification.is_security_relevant());
        assert_eq!(classification.primitive, Primitive::OobReadInfoLeak);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.reason.contains("READ"));
    }

    #[test]
    fn use_after_free_read_is_an_info_leak() {
        let classification = classify(&parse(UAF));
        assert_eq!(classification.severity, Severity::InfoLeak);
        assert_eq!(classification.primitive, Primitive::UafReadInfoLeak);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.casr.is_some());
    }

    #[test]
    fn allocation_exhaustion_is_not_exploitable() {
        let oom = parse(
            "==1==ERROR: AddressSanitizer: allocator is out of memory trying to allocate \
             0xffffffffffffffff bytes\n",
        );
        let classification = classify(&oom);
        assert_eq!(classification.severity, Severity::NotExploitable);
        assert_eq!(classification.primitive, Primitive::ResourceExhaustionOom);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.reason.contains("allocation exhaustion"));

        let too_big = parse(
            "==2==ERROR: AddressSanitizer: requested allocation size 0x7fffffffffffffff \
             exceeds maximum supported size of 0x10000000000\n",
        );
        let classification = classify(&too_big);
        assert_eq!(classification.severity, Severity::NotExploitable);
        assert_eq!(classification.primitive, Primitive::ResourceExhaustionOom);
    }

    #[test]
    fn double_free_is_upgraded_by_redzone() {
        let classification = classify(&parse(DOUBLE_FREE));
        assert_eq!(classification.severity, Severity::ProbablyExploitable);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert_eq!(classification.primitive, Primitive::DoubleFree);
        assert!(classification.is_exploitable());
        assert!(classification.casr.is_some());
        assert!(classification.reason.contains("double-free"));
    }

    #[test]
    fn null_deref_uses_casr_near_null_class() {
        let classification = classify(&null_report(0));
        assert_eq!(classification.severity, Severity::NotExploitable);
        assert_eq!(classification.primitive, Primitive::NullDeref);
        assert_eq!(
            classification
                .casr
                .as_ref()
                .map(|casr| casr.short_description.as_str()),
            Some("SourceAvNearNull")
        );
    }

    #[test]
    fn wild_pointer_is_not_exploitable_as_a_read() {
        let classification = classify(&parse(WILD_PTR));
        assert_eq!(classification.severity, Severity::NotExploitable);
        assert_eq!(classification.primitive, Primitive::WildPointerAccess);
        assert!(classification.casr.is_some());
    }

    #[test]
    fn unknown_report_is_not_guessed() {
        let classification = classify(&SanitizerReport::parse("not a sanitizer report"));
        assert_eq!(classification.severity, Severity::Unknown);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.casr.is_none());
        assert!(classification.reason.contains("libcasr"));
    }

    #[test]
    fn casr_input_puts_error_first_then_access() {
        let oob = casr_lines(&parse(OOB_WRITE));
        assert!(oob[0].contains("ERROR: AddressSanitizer"));
        assert!(oob[1].contains("WRITE of size"));
        assert!(oob.iter().any(|line| line.contains("SUMMARY:")));

        let null = casr_lines(&parse(NULL_DEREF));
        assert!(null[0].contains("ERROR: AddressSanitizer"));
        assert!(null[1].contains("The signal is caused by a READ"));
        assert!(null.iter().any(|line| line.contains("SUMMARY:")));
    }

    #[test]
    fn one_consistent_near_null_group_is_not_security_relevant() {
        let first = null_report(0x10);
        let second = null_report(0x10);
        let assessment = assess_group(&[&first, &second]);
        assert!(!assessment.security_relevant);
        assert_eq!(assessment.decided_by, DecidedBy::Redzone);
        assert_eq!(
            assessment.fault_addresses,
            vec![FaultAddress::NearNull(0x10), FaultAddress::NearNull(0x10)]
        );
    }

    #[test]
    fn single_near_null_crash_is_consistent() {
        let report = null_report(0);
        assert!(!group_is_security_relevant(&[&report]));
    }

    #[test]
    fn different_near_null_offsets_are_security_relevant() {
        let first = null_report(0x10);
        let second = null_report(0x4000);
        let assessment = assess_group(&[&first, &second]);
        assert!(assessment.security_relevant);
        assert!(assessment.reason.contains("different"));
    }

    #[test]
    fn wild_address_makes_the_group_security_relevant() {
        let first = null_report(0x10);
        let second = null_report(0x8000);
        assert!(group_is_security_relevant(&[&first, &second]));
    }

    #[test]
    fn missing_address_makes_the_group_security_relevant() {
        let first = null_report(0x10);
        let mut second = null_report(0x10);
        second.fault_address = None;
        let assessment = assess_group(&[&first, &second]);
        assert!(assessment.security_relevant);
        assert!(assessment.reason.contains("no parsed fault address"));
    }

    #[test]
    fn non_asan_segv_group_is_not_exempted() {
        let mut report = null_report(0);
        report.kind = SanitizerKind::Unknown;
        assert!(group_is_security_relevant(&[&report]));
    }

    #[test]
    fn non_segv_group_does_not_get_the_near_null_exception() {
        let report = parse(OOB_WRITE);
        assert!(group_is_security_relevant(&[&report]));
    }

    #[test]
    fn empty_group_is_not_security_relevant() {
        let assessment = assess_group(&[]);
        assert!(!assessment.security_relevant);
        assert!(assessment.reason.contains("empty"));
    }

    #[test]
    fn casr_failure_keeps_deterministic_policies() {
        let double_free = classify_without_casr(&parse(DOUBLE_FREE), "synthetic CASR failure");
        assert_eq!(double_free.severity, Severity::ProbablyExploitable);
        assert_eq!(double_free.decided_by, DecidedBy::Redzone);
        assert!(double_free.casr.is_none());

        let write = classify_without_casr(&parse(OOB_WRITE), "synthetic CASR failure");
        assert_eq!(write.severity, Severity::Exploitable);
        assert_eq!(write.decided_by, DecidedBy::Redzone);

        let read = classify_without_casr(&parse(OOB_READ), "synthetic CASR failure");
        assert_eq!(read.severity, Severity::InfoLeak);
        assert_eq!(read.primitive, Primitive::OobReadInfoLeak);
        assert_eq!(read.decided_by, DecidedBy::Redzone);
    }

    #[test]
    fn casr_failure_for_other_classes_is_unknown() {
        let leak = parse("==1==ERROR: LeakSanitizer: detected memory leaks\n");
        let classification = classify_without_casr(&leak, "synthetic CASR failure");
        assert_eq!(classification.severity, Severity::Unknown);
        assert_eq!(classification.decided_by, DecidedBy::Redzone);
        assert!(classification.casr.is_none());
        assert!(classification.reason.contains("synthetic CASR failure"));
    }

    #[test]
    fn primitive_taxonomy_covers_core_classes() {
        assert_eq!(primitive_for(&parse(OOB_WRITE)), Primitive::OobWrite);
        assert_eq!(primitive_for(&parse(OOB_READ)), Primitive::OobReadInfoLeak);
        assert_eq!(primitive_for(&parse(UAF)), Primitive::UafReadInfoLeak);
        assert_eq!(primitive_for(&parse(DOUBLE_FREE)), Primitive::DoubleFree);
        assert_eq!(primitive_for(&parse(NULL_DEREF)), Primitive::NullDeref);
        assert_eq!(
            primitive_for(&parse(WILD_PTR)),
            Primitive::WildPointerAccess
        );
        assert_eq!(
            primitive_for(&parse(
                "==1==ERROR: AddressSanitizer: allocator is out of memory trying to allocate 1 byte\n"
            )),
            Primitive::ResourceExhaustionOom
        );
    }

    #[test]
    fn security_relevance_includes_info_leaks() {
        let read = classify(&parse(OOB_READ));
        assert!(read.is_security_relevant());
        let write = classify(&parse(OOB_WRITE));
        assert!(write.is_security_relevant());
        let undefined = classify(&parse(UBSAN));
        assert!(!undefined.is_security_relevant());
    }

    #[test]
    fn casr_severity_mapping_is_explicit() {
        assert_eq!(map_casr_severity("EXPLOITABLE"), Severity::Exploitable);
        assert_eq!(
            map_casr_severity("PROBABLY_EXPLOITABLE"),
            Severity::ProbablyExploitable
        );
        assert_eq!(
            map_casr_severity("NOT_EXPLOITABLE"),
            Severity::NotExploitable
        );
        assert_eq!(map_casr_severity("UNDEFINED"), Severity::Unknown);
        assert_eq!(map_casr_severity("SOMETHING_NEW"), Severity::Unknown);
    }
}
