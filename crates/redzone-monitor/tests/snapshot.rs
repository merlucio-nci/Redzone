#![allow(clippy::unwrap_used, clippy::expect_used, clippy::float_cmp)]
use std::fs;
use std::path::Path;

use redzone_core::{Store, TreeProvenance};
use redzone_monitor::{MonitorError, NoticeCode, Snapshot};

const OOB_WRITE: &str = include_str!("../../redzone-core/tests/fixtures/asan_oob_write.txt");
const OOB_READ: &str = include_str!("../../redzone-core/tests/fixtures/asan_oob_read.txt");
const UNSYMBOLIZED: &str = include_str!("../../redzone-core/tests/fixtures/unsymbolized.txt");
const STATS: &str = include_str!("../../redzone-fuzz/tests/fixtures/fuzzer_stats.txt");
const PLOT: &str = include_str!("../../redzone-fuzz/tests/fixtures/plot_data.txt");

const PLOT_HEADER: &str = "# relative_time, cycles_done, cur_item, corpus_count, pending_total, \
                           pending_favs, map_size, saved_crashes, saved_hangs, max_depth, \
                           execs_per_sec, total_execs, edges_found";

fn store_with(crashes: &[(&str, &[u8])]) -> (Store, i64) {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .create_campaign("libpng", TreeProvenance::Field)
        .unwrap();
    for (report, input) in crashes {
        store.insert_crash(id, input, report).unwrap();
    }
    (store, id)
}

fn write_findings(directory: &Path, stats: bool, plot: &str) {
    let main = directory.join("main");
    fs::create_dir_all(&main).unwrap();
    if stats {
        fs::write(main.join("fuzzer_stats"), STATS).unwrap();
    }
    if !plot.is_empty() {
        fs::write(main.join("plot_data"), plot).unwrap();
    }
}

#[test]
fn reads_groups_stats_and_coverage() {
    let (store, id) = store_with(&[
        (OOB_WRITE, b"seed"),
        (OOB_WRITE, b"seed2"),
        (OOB_READ, b"read"),
        (UNSYMBOLIZED, b"raw"),
    ]);
    let findings = tempfile::tempdir().unwrap();
    write_findings(findings.path(), true, PLOT);

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    assert_eq!(snapshot.campaign.id, id);
    assert_eq!(snapshot.campaign.target, "libpng");
    assert_eq!(snapshot.campaign.status.as_str(), "running");
    assert_eq!(snapshot.campaign.provenance.as_str(), "field");
    assert_eq!(snapshot.findings, findings.path());

    let stats = snapshot.stats.as_ref().unwrap();
    assert_eq!(stats.execs_done, 1685);
    assert_eq!(stats.edges_found, 3);
    assert_eq!(stats.instances, 1);
    assert_eq!(stats.execs_per_sec, 336.73);

    assert_eq!(snapshot.coverage.instance.as_deref(), Some("main"));
    assert_eq!(snapshot.coverage.points.len(), 1);
    assert_eq!(snapshot.coverage.latest_edges, Some(3));
    assert_eq!(snapshot.coverage.notice, None);

    assert_eq!(snapshot.groups.len(), 2);
    assert_eq!(snapshot.unkeyed.len(), 1);
    assert_eq!(snapshot.totals.crashes, 4);
    assert_eq!(snapshot.totals.groups, 2);
    assert_eq!(snapshot.totals.unkeyed, 1);
    assert_eq!(snapshot.totals.latest_edges, Some(3));
    assert_eq!(snapshot.totals.execs_done, 1685);
    assert!(snapshot.has_notice(NoticeCode::UnkeyedCrashes));
    assert!(!snapshot.has_notice(NoticeCode::NoCurveRecorded));
    assert!(!snapshot.has_notice(NoticeCode::NoFuzzerStats));

    let write_group = snapshot
        .groups
        .iter()
        .find(|group| group.summary.contains("oob_write"))
        .unwrap();
    assert_eq!(write_group.crash_count, 2);
    assert_eq!(write_group.crash_ids.len(), 2);
    assert_eq!(write_group.poc_preview, b"seed");
    assert!(!write_group.frames.is_empty());
    assert_eq!(write_group.frames[0].function, "oob_write");
    assert_eq!(write_group.classification.severity.as_str(), "exploitable");
}

#[test]
fn live_hardening_and_heap_summary_are_populated_for_a_binary_target() {
    let store = Store::open_in_memory().unwrap();
    let target = std::env::current_exe().unwrap().display().to_string();
    let id = store
        .create_campaign(&target, TreeProvenance::Field)
        .unwrap();
    store.insert_crash(id, b"seed", OOB_WRITE).unwrap();
    let findings = tempfile::tempdir().unwrap();

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    let hardening = snapshot.hardening.as_ref().expect("hardening profile");
    assert!(hardening.summary.contains("PIE="));
    assert!(hardening.summary.contains("NX="));
    let summary = snapshot.groups[0]
        .heap_summary
        .as_deref()
        .expect("heap summary");
    assert!(summary.contains("16-byte chunk"));
    assert!(summary.contains("after"));
}

#[test]
fn missing_findings_is_a_notice_not_an_error() {
    let (store, id) = store_with(&[(OOB_WRITE, b"seed")]);
    let findings = tempfile::tempdir().unwrap();
    let missing = findings.path().join("does-not-exist");

    let snapshot = Snapshot::read(&store, id, &missing).unwrap();
    assert!(snapshot.stats.is_none());
    assert!(snapshot.coverage.points.is_empty());
    assert!(snapshot.has_notice(NoticeCode::FindingsMissing));
    assert!(snapshot.has_notice(NoticeCode::NoCurveRecorded));
}

#[test]
fn missing_plot_data_is_a_curve_notice_but_stats_still_work() {
    let (store, id) = store_with(&[(OOB_WRITE, b"seed")]);
    let findings = tempfile::tempdir().unwrap();
    write_findings(findings.path(), true, "");

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    assert!(snapshot.stats.is_some());
    assert!(snapshot.coverage.points.is_empty());
    assert!(snapshot.has_notice(NoticeCode::NoCurveRecorded));
}

#[test]
fn missing_stats_is_a_notice_but_coverage_still_works() {
    let (store, id) = store_with(&[(OOB_WRITE, b"seed")]);
    let findings = tempfile::tempdir().unwrap();
    write_findings(findings.path(), false, PLOT);

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    assert!(snapshot.stats.is_none());
    assert_eq!(snapshot.coverage.points.len(), 1);
    assert!(snapshot.has_notice(NoticeCode::NoFuzzerStats));
}

#[test]
fn coverage_drop_emits_resumed_campaign() {
    let (store, id) = store_with(&[(OOB_WRITE, b"seed")]);
    let findings = tempfile::tempdir().unwrap();
    let plot = format!(
        "{PLOT_HEADER}\n1, 1, 0, 1, 0, 0, 10%, 0, 0, 1, 100.0, 10, 20\n\
         2, 2, 0, 1, 0, 0, 10%, 0, 0, 1, 100.0, 20, 25\n\
         3, 3, 0, 2, 0, 0, 10%, 0, 0, 1, 100.0, 30, 22\n"
    );
    write_findings(findings.path(), true, &plot);

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    assert_eq!(snapshot.coverage.notice, Some(NoticeCode::ResumedCampaign));
    assert!(snapshot.has_notice(NoticeCode::ResumedCampaign));
}

#[test]
fn missing_campaign_is_the_only_expected_error() {
    let store = Store::open_in_memory().unwrap();
    let findings = tempfile::tempdir().unwrap();
    let error = Snapshot::read(&store, 99, findings.path()).unwrap_err();
    assert!(matches!(
        error,
        MonitorError::CampaignNotFound { campaign_id: 99 }
    ));
}

#[test]
fn preview_is_capped_at_256_bytes() {
    let (store, id) = store_with(&[(OOB_WRITE, &[0xab; 300])]);
    let findings = tempfile::tempdir().unwrap();
    write_findings(findings.path(), true, PLOT);

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    let group = snapshot.groups.first().unwrap();
    assert_eq!(group.input_size, 300);
    assert_eq!(group.poc_preview.len(), 256);
    assert_eq!(group.poc_preview[0], 0xab);
}

#[test]
fn empty_campaign_has_no_crashes_notice_and_zero_totals() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .create_campaign("libpng", TreeProvenance::Unknown)
        .unwrap();
    let findings = tempfile::tempdir().unwrap();
    write_findings(findings.path(), true, PLOT);

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    assert_eq!(snapshot.totals.crashes, 0);
    assert_eq!(snapshot.totals.groups, 0);
    assert_eq!(snapshot.totals.unkeyed, 0);
    assert_eq!(snapshot.totals.execs_done, 1685);
    assert_eq!(snapshot.totals.latest_edges, Some(3));
    assert!(snapshot.has_notice(NoticeCode::NoCrashes));
    assert!(!snapshot.has_crashes());
}
