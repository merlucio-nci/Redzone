#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;

use redzone_core::{Store, TreeProvenance};
use redzone_monitor::Snapshot;
use redzone_tui::render_to_string;

const OOB_WRITE: &str = include_str!("../../redzone-core/tests/fixtures/asan_oob_write.txt");
const OOB_READ: &str = include_str!("../../redzone-core/tests/fixtures/asan_oob_read.txt");
const UNSYMBOLIZED: &str = include_str!("../../redzone-core/tests/fixtures/unsymbolized.txt");
const STATS: &str = include_str!("../../redzone-fuzz/tests/fixtures/fuzzer_stats.txt");
const PLOT: &str = include_str!("../../redzone-fuzz/tests/fixtures/plot_data.txt");

fn fixture_snapshot() -> (Snapshot, tempfile::TempDir) {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .create_campaign("libpng", TreeProvenance::Field)
        .unwrap();
    for (report, input) in [
        (OOB_WRITE, b"seed".as_slice()),
        (OOB_WRITE, b"seed2".as_slice()),
        (OOB_READ, b"read".as_slice()),
        (UNSYMBOLIZED, b"raw".as_slice()),
    ] {
        store.insert_crash(id, input, report).unwrap();
    }

    let findings = tempfile::tempdir().unwrap();
    let main = findings.path().join("main");
    fs::create_dir_all(&main).unwrap();
    fs::write(main.join("fuzzer_stats"), STATS).unwrap();
    fs::write(main.join("plot_data"), PLOT).unwrap();

    let snapshot = Snapshot::read(&store, id, findings.path()).unwrap();
    (snapshot, findings)
}

#[test]
fn cli_tui_and_dashboard_report_the_same_numbers() {
    let (snapshot, _findings) = fixture_snapshot();

    let crashes = redzone::render_crashes(&snapshot);
    assert!(crashes.contains("crashes=4 groups=2 unkeyed=1"));
    assert!(crashes.contains("execs=1685 edges=3"));
    assert!(crashes.contains("latest_edges=3"));

    let coverage = redzone::render_coverage(&snapshot);
    assert!(coverage.contains("crashes=4 groups=2 unkeyed=1"));
    assert!(coverage.contains("execs=1685 edges=3"));
    assert!(coverage.contains("latest_edges=3"));

    let tui = render_to_string(&snapshot).unwrap();
    assert!(tui.contains("Crashes 4"));
    assert!(tui.contains("Groups 2"));
    assert!(tui.contains("Unkeyed 1"));
    assert!(tui.contains("Edges 3"));
    assert!(tui.contains("Execs 1685"));

    let dashboard = redzone_dashboard::snapshot_json(&snapshot).unwrap();
    let json: serde_json::Value = serde_json::from_str(&dashboard).unwrap();
    assert_eq!(json["totals"]["crashes"], 4);
    assert_eq!(json["totals"]["groups"], 2);
    assert_eq!(json["totals"]["unkeyed"], 1);
    assert_eq!(json["totals"]["execs_done"], 1685);
    assert_eq!(json["totals"]["latest_edges"], 3);
}
