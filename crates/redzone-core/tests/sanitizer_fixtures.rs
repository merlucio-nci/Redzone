#![allow(clippy::unwrap_used, clippy::expect_used)]
use redzone_core::hash::{canonical_frames, stack_hash};
use redzone_core::{AccessKind, BugClass, Frame, SanitizerKind, SanitizerReport, ShadowByte};

const OOB_WRITE: &str = include_str!("fixtures/asan_oob_write.txt");
const OOB_READ: &str = include_str!("fixtures/asan_oob_read.txt");
const UAF: &str = include_str!("fixtures/asan_uaf.txt");
const DOUBLE_FREE: &str = include_str!("fixtures/asan_double_free.txt");
const NULL_DEREF: &str = include_str!("fixtures/asan_null_deref.txt");
const WILD_PTR: &str = include_str!("fixtures/asan_wild_ptr.txt");
const UBSAN: &str = include_str!("fixtures/ubsan_overflow.txt");
const UNSYMBOLIZED: &str = include_str!("fixtures/unsymbolized.txt");
const MIXED: &str = include_str!("fixtures/mixed.txt");

fn parse(raw: &str) -> SanitizerReport {
    SanitizerReport::parse(raw)
}

#[test]
fn parses_heap_buffer_overflow_write() {
    let report = parse(OOB_WRITE);
    assert_eq!(report.kind, SanitizerKind::Address);
    assert_eq!(
        report.class,
        BugClass::HeapBufferOverflow(AccessKind::Write)
    );
    assert_eq!(report.access(), AccessKind::Write);
    assert!(report.fault_address.is_some());
    assert!(report.frames[0].function == "oob_write");
    assert!(
        report.frames[0]
            .file
            .as_deref()
            .unwrap()
            .ends_with("asan_oob_write.c")
    );
    assert!(report.frames[0].is_symbolized());
    assert!(
        report
            .summary
            .as_deref()
            .unwrap()
            .contains("heap-buffer-overflow")
    );
    assert_eq!(report.fault_shadow(), Some(ShadowByte::HeapLeftRedzone));
    assert!(stack_hash(&report).is_some());
}

#[test]
fn parses_heap_buffer_overflow_read() {
    let report = parse(OOB_READ);
    assert_eq!(report.kind, SanitizerKind::Address);
    assert_eq!(report.class, BugClass::HeapBufferOverflow(AccessKind::Read));
    assert_eq!(report.access(), AccessKind::Read);
    assert!(report.frames[0].function == "oob_read");
    assert!(stack_hash(&report).is_some());
}

#[test]
fn parses_use_after_free_with_freed_shadow_byte() {
    let report = parse(UAF);
    assert_eq!(report.kind, SanitizerKind::Address);
    assert_eq!(report.class, BugClass::UseAfterFree(AccessKind::Read));
    assert_eq!(report.frames[0].function, "uaf_read");
    assert_eq!(report.fault_shadow_byte, Some(0xfd));
    assert_eq!(report.fault_shadow(), Some(ShadowByte::FreedHeap));
    let hash = stack_hash(&report).unwrap();
    assert_eq!(hash.len(), 64);
}

#[test]
fn parses_double_free() {
    let report = parse(DOUBLE_FREE);
    assert_eq!(report.class, BugClass::DoubleFree);
    assert_eq!(report.access(), AccessKind::Unknown);
    assert_eq!(report.fault_address, None);
    assert_eq!(report.frames[0].function, "free");
    let canonical = canonical_frames(&report).unwrap();
    assert!(canonical[0].contains("double_free_bug"));
    assert!(stack_hash(&report).is_some());
    assert!(report.summary.as_deref().unwrap().contains("double-free"));
}

#[test]
fn parses_null_dereference() {
    let report = parse(NULL_DEREF);
    assert_eq!(report.class, BugClass::Segv(AccessKind::Read));
    assert_eq!(report.fault_address, Some(0));
    assert_eq!(report.frames[0].function, "null_deref");
    assert!(stack_hash(&report).is_some());
}

#[test]
fn parses_wild_pointer_dereference() {
    let report = parse(WILD_PTR);
    assert_eq!(report.class, BugClass::Segv(AccessKind::Read));
    let address = report.fault_address.unwrap();
    assert_ne!(address, 0);
    assert_eq!(report.frames[0].function, "wild_ptr");
    assert!(stack_hash(&report).is_some());
}

#[test]
fn parses_ubsan_integer_overflow() {
    let report = parse(UBSAN);
    assert_eq!(report.kind, SanitizerKind::Undefined);
    assert_eq!(report.class, BugClass::IntegerOverflow);
    assert_eq!(report.access(), AccessKind::Unknown);
    assert_eq!(report.fault_address, None);
    assert_eq!(report.frames[0].function, "ubsan_overflow");
    assert!(report.frames[0].is_symbolized());
    assert!(
        report
            .summary
            .as_deref()
            .unwrap()
            .contains("UndefinedBehaviorSanitizer")
    );
    assert!(stack_hash(&report).is_some());
}

#[test]
fn refuses_hash_when_every_frame_is_unsymbolized() {
    let report = parse(UNSYMBOLIZED);
    assert_eq!(report.kind, SanitizerKind::Address);
    assert!(!report.frames.is_empty());
    assert!(report.frames.iter().all(|frame| !frame.is_symbolized()));
    assert!(canonical_frames(&report).is_none());
    assert!(stack_hash(&report).is_none());
}

#[test]
fn refuses_hash_when_any_surviving_frame_is_unsymbolized() {
    let report = parse(MIXED);
    assert_eq!(report.kind, SanitizerKind::Address);
    assert_eq!(report.frames[0].function, "lib_crash");
    assert!(!report.frames[0].is_symbolized());
    assert!(report.frames.iter().any(|frame| frame.function == "driver"));
    assert!(report.frames.iter().any(Frame::is_symbolized));
    assert!(canonical_frames(&report).is_none());
    assert!(stack_hash(&report).is_none());
}

#[test]
fn read_and_write_overflow_hashes_differ() {
    let write = parse(OOB_WRITE);
    let read = parse(OOB_READ);
    assert_ne!(stack_hash(&write), stack_hash(&read));
}

#[test]
fn every_keyed_fixture_has_a_sha256_length_hash() {
    for raw in [
        OOB_WRITE,
        OOB_READ,
        UAF,
        DOUBLE_FREE,
        NULL_DEREF,
        WILD_PTR,
        UBSAN,
    ] {
        let report = parse(raw);
        let hash = stack_hash(&report).expect("fixture should be keyed");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|character| character.is_ascii_hexdigit()));
    }
}
