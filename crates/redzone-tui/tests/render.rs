#![allow(clippy::unwrap_used)]
use std::path::PathBuf;

use redzone_monitor::{
    BugGroup, CampaignStatus, CampaignView, ClassificationView, CoverageView, DecidedBy, FrameView,
    HardeningView, Provenance, Severity, Snapshot, StatsView, Totals,
};
use redzone_tui::{UiState, hexdump, render_to_string};

fn sample_snapshot() -> Snapshot {
    Snapshot {
        campaign: CampaignView {
            id: 1,
            target: "libpng".to_owned(),
            status: CampaignStatus::Running,
            provenance: Provenance::Field,
            created_at: "2026-10-31T00:00:00Z".to_owned(),
        },
        findings: PathBuf::from("/tmp/findings"),
        stats: Some(StatsView {
            execs_done: 1685,
            edges_found: 3,
            saved_crashes: 0,
            saved_hangs: 0,
            execs_per_sec: 336.73,
            instances: 1,
        }),
        coverage: CoverageView {
            instance: Some("main".to_owned()),
            points: Vec::new(),
            latest_edges: Some(3),
            notice: None,
        },
        groups: vec![BugGroup {
            stack_hash: "abc".to_owned(),
            crash_ids: vec![1],
            crash_count: 1,
            representative_id: 1,
            input_size: 4,
            poc_preview: b"seed".to_vec(),
            summary: "heap-buffer-overflow-write in oob_write".to_owned(),
            classification: ClassificationView {
                severity: Severity::Exploitable,
                decided_by: DecidedBy::Casr,
                short_description: "heap-buffer-overflow(write)".to_owned(),
                reason: "test".to_owned(),
            },
            primitive: "oob_write".to_owned(),
            security_relevant: true,
            security_reason: "test".to_owned(),
            heap_summary: Some("0 bytes after 16-byte chunk (glibc tcache/fastbin 0x20)".to_owned()),
            frames: vec![FrameView {
                function: "oob_write".to_owned(),
                file: Some("/src/a.c".to_owned()),
                line: Some(7),
                column: Some(16),
            }],
        }],
        unkeyed: Vec::new(),
        notices: Vec::new(),
        totals: Totals {
            crashes: 1,
            groups: 1,
            exploitable: 1,
            latest_edges: Some(3),
            execs_done: 1685,
            ..Totals::default()
        },
        hardening: Some(HardeningView {
            binary_path: "/tmp/target".to_owned(),
            summary: "PIE=enabled NX=enabled Canary=disabled RELRO=full FORTIFY=enabled CET=enabled/disabled".to_owned(),
            pie: "enabled".to_owned(),
            nx: "enabled".to_owned(),
            stack_canary: "disabled".to_owned(),
            relro: "full".to_owned(),
            fortify: "enabled".to_owned(),
            cet_ibt: "enabled".to_owned(),
            cet_shstk: "disabled".to_owned(),
            asan_instrumented: false,
            host_aslr_level: Some(2),
        }),
    }
}

#[test]
fn renders_the_snapshot_numbers_and_details() {
    let text = render_to_string(&sample_snapshot()).unwrap();
    assert!(text.contains("Crashes 1"));
    assert!(text.contains("Groups 1"));
    assert!(text.contains("Edges 3"));
    assert!(text.contains("Severity exploitable=1"));
    assert!(text.contains("info_leak=0"));
    assert!(text.contains("[exploitable | oob_write]"));
    assert!(text.contains("Coverage instance=main"));
    assert!(text.contains("heap-buffer-overflow-write in oob_write"));
    assert!(text.contains("Hexdump"));
    assert!(text.contains("00000000"));
    assert!(text.contains("Hardening PIE=enabled"));
    assert!(text.contains("Heap: 0 bytes after 16-byte chunk"));
}

#[test]
fn hexdump_is_bounded_and_printable() {
    let dump = hexdump(b"ABC\x00");
    assert!(dump.contains("41 42 43 00"));
    assert!(dump.contains("ABC."));
}

#[test]
fn selection_is_clamped() {
    let mut state = UiState::default();
    state.next(0);
    assert_eq!(state.selected_group, 0);
    state.next(2);
    assert_eq!(state.selected_group, 1);
    state.next(2);
    assert_eq!(state.selected_group, 1);
    state.previous(2);
    assert_eq!(state.selected_group, 0);
    state.previous(2);
    assert_eq!(state.selected_group, 0);
}
