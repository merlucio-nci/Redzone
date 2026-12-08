#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn help_lists_every_pipeline_verb() {
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    for verb in [
        "surface",
        "harness",
        "verify",
        "build",
        "fuzz",
        "hangs",
        "diff-fuzz",
        "corpus",
        "crashes",
        "coverage",
        "import",
        "minimize",
        "advisory",
        "bundle",
        "report",
        "tui",
        "serve",
        "bench",
        "rank-eval",
        "llm",
        "dossier",
    ] {
        assert!(text.contains(verb), "missing `{verb}` in help:\n{text}");
    }
}

#[test]
fn bench_rejects_an_incomplete_arm_pair() {
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "bench",
            "--arm",
            "before=/bin/true",
            "--seeds",
            "/tmp",
            "--trials",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("after=<binary>") || text.contains("both before"));
}

#[test]
fn bundle_cli_uses_a_verified_minimized_input() {
    use std::fs;

    use redzone_core::{Store, TreeProvenance};

    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("redzone.db");
    let store = Store::open(&db).unwrap();
    let campaign = store
        .create_campaign("fixture", TreeProvenance::Field)
        .unwrap();
    let report = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    store.insert_crash(campaign, b"seed", report).unwrap();
    let crashes = store.crashes_for_campaign(campaign).unwrap();
    let hash = crashes[0].stack_hash.clone().unwrap();
    let prefix = &hash[..12];

    let minimized = directory.path().join("minimized");
    fs::create_dir_all(&minimized).unwrap();
    fs::write(minimized.join(format!("{prefix}.min")), b"min").unwrap();
    let bundles = directory.path().join("bundles");
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "bundle",
            "--db",
            db.to_str().unwrap(),
            "--campaign",
            "1",
            "--out",
            bundles.to_str().unwrap(),
            "--minimized-dir",
            minimized.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bundle = bundles.join(prefix);
    for name in [
        "advisory.md",
        "advisory.json",
        "poc.bin",
        "report.txt",
        "reproduce.sh",
    ] {
        assert!(bundle.join(name).is_file(), "missing {name}");
    }
    assert_eq!(fs::read(bundle.join("poc.bin")).unwrap(), b"min");
    assert!(
        fs::read_to_string(bundle.join("advisory.md"))
            .unwrap()
            .contains("Minimized: yes")
    );
}

#[test]
fn report_cli_emits_sarif_and_osv_json() {
    use redzone_core::{Store, TreeProvenance};

    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("redzone.db");
    let store = Store::open(&db).unwrap();
    let campaign = store
        .create_campaign("fixture", TreeProvenance::Field)
        .unwrap();
    let report = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    store.insert_crash(campaign, b"seed", report).unwrap();

    let sarif = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "report",
            "--db",
            db.to_str().unwrap(),
            "--campaign",
            "1",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert!(sarif.status.success());
    let sarif_text = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_text.contains("\"version\": \"2.1.0\""));
    assert!(sarif_text.contains("CWE-787"));

    let json = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "report",
            "--db",
            db.to_str().unwrap(),
            "--campaign",
            "1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(json.status.success());
    assert!(String::from_utf8_lossy(&json.stdout).contains("database_specific"));
}

#[test]
fn coverage_cli_reads_findings_without_a_database() {
    use std::fs;

    let directory = tempfile::tempdir().unwrap();
    let instance = directory.path().join("findings/main");
    fs::create_dir_all(&instance).unwrap();
    fs::write(
        instance.join("plot_data"),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../redzone-fuzz/tests/fixtures/plot_data.txt"
        )),
    )
    .unwrap();
    fs::write(
        instance.join("fuzzer_stats"),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../redzone-fuzz/tests/fixtures/fuzzer_stats.txt"
        )),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "coverage",
            "--findings",
            directory.path().join("findings").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("latest_edges="));
    assert!(text.contains("stats: execs="));
}

#[test]
fn harness_cli_discovers_a_public_header() {
    use std::fs;

    let directory = tempfile::tempdir().unwrap();
    fs::write(
        directory.path().join("fixture.h"),
        "#ifndef FIXTURE_H\n#define FIXTURE_H\n#include <stddef.h>\n\
         int direct_parse(const unsigned char *data, size_t size);\n#endif\n",
    )
    .unwrap();
    fs::write(
        directory.path().join("fixture.c"),
        "#include \"fixture.h\"\n\
         int direct_parse(const unsigned char *data, size_t size) {\n\
             return (data != NULL) ? (int)size : 0;\n}\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "harness",
            directory.path().to_str().unwrap(),
            "--entry",
            "direct_parse",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("LLVMFuzzerTestOneInput"));
    assert!(text.contains("#include \"fixture.h\""));
}

#[test]
fn redzone_menu_launches_and_exits_cleanly() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"0\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("REDZONE"));
    assert!(text.contains("Select action"));
    assert!(text.contains("REDZONE closed"));
}

#[test]
fn dossier_cli_writes_artifacts_without_a_binary() {
    use std::fs;

    use redzone_core::{Store, TreeProvenance};

    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("redzone.db");
    let store = Store::open(&db).unwrap();
    let campaign = store
        .create_campaign("fixture", TreeProvenance::Field)
        .unwrap();
    let report = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    store.insert_crash(campaign, b"seed", report).unwrap();
    let out = directory.path().join("dossiers");
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "dossier",
            "--db",
            db.to_str().unwrap(),
            "--campaign",
            "1",
            "--out",
            out.to_str().unwrap(),
            "--max-probes",
            "1",
            "--lab-unpoison",
            "--fast",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("REDZONE AUTOPSY"));
    assert!(text.contains("Hardening profile unavailable") || text.contains("hardening"));

    let group_dir = fs::read_dir(&out)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("dossier group directory");
    for name in [
        "dossier.md",
        "dossier.json",
        "gdb.cmd",
        "influence.svg",
        "heap.svg",
        "poc.bin",
        "report.txt",
    ] {
        assert!(group_dir.join(name).is_file(), "missing {name}");
    }
    let markdown = fs::read_to_string(group_dir.join("dossier.md")).unwrap();
    assert!(markdown.contains("Heap geometry"));
    assert!(markdown.contains("Input influence"));
    assert!(markdown.contains("Hardening profile unavailable"));
    assert!(markdown.contains("LAB-ONLY"));
}

#[test]
fn redzone_menu_advanced_dossier_shortcut_runs() {
    use std::fs;

    use redzone_core::{Store, TreeProvenance};

    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("redzone.db");
    let store = Store::open(&db).unwrap();
    let campaign = store
        .create_campaign("fixture", TreeProvenance::Field)
        .unwrap();
    let report = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    store.insert_crash(campaign, b"seed", report).unwrap();
    let out = directory.path().join("menu-dossiers");
    let input = format!(
        "R\n{}\n1\n\n{}\n\n\nN\n1\n\n\n0\n",
        db.display(),
        out.display()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("REDZONE AUTOPSY"), "menu dossier did not run");
    assert!(text.contains("REDZONE closed"));
    assert!(fs::read_dir(&out).unwrap().next().is_some());
}

#[test]
fn redzone_menu_quick_dossier_shortcut_runs() {
    use std::fs;

    use redzone_core::{Store, TreeProvenance};

    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("redzone.db");
    let store = Store::open(&db).unwrap();
    let campaign = store
        .create_campaign("fixture", TreeProvenance::Field)
        .unwrap();
    let report = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    store.insert_crash(campaign, b"seed", report).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .current_dir(directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"r\n\n\n0\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Quick autopsy"));
    assert!(text.contains("REDZONE AUTOPSY"));
    assert!(text.contains("REDZONE closed"));
    let dossiers = directory.path().join("dossiers");
    assert!(
        fs::read_dir(&dossiers).unwrap().next().is_some(),
        "quick dossier wrote no artifacts"
    );
}
