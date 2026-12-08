#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::process::Command;
use std::time::Duration;

use redzone_autopsy::{PostRedzone, probe_lab};
use redzone_core::SanitizerReport;

const SOURCE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) { return 2; }
    FILE *file = fopen(argv[1], "rb");
    if (file == NULL) { return 3; }
    unsigned char input[32];
    size_t size = fread(input, 1, sizeof(input), file);
    fclose(file);
    unsigned char *buffer = malloc(4);
    if (buffer == NULL) { return 4; }
    memcpy(buffer, input, size);
    free(buffer);
    return 0;
}
"#;

#[test]
fn lab_unpoisons_the_redzone_and_observes_post_detection_behavior() {
    if std::env::consts::ARCH != "x86_64" {
        eprintln!("skipping redzone-lab test: host is not x86-64");
        return;
    }
    if !tool_works("clang", &["--version"]) || !tool_works("gdb", &["--version"]) {
        eprintln!("skipping redzone-lab test: clang or gdb is unavailable");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("target.c");
    fs::write(&source, SOURCE).unwrap();
    let target = directory.path().join("target");
    let compile = Command::new("clang")
        .args(["-g", "-O0", "-fno-omit-frame-pointer", "-fsanitize=address"])
        .arg(&source)
        .arg("-o")
        .arg(&target)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let input = directory.path().join("poc.bin");
    fs::write(&input, b"AAAAAAA").unwrap();
    let run = Command::new(&target).arg(&input).output().unwrap();
    assert!(!run.status.success(), "target unexpectedly exited cleanly");
    let report_text = String::from_utf8_lossy(&run.stderr).into_owned();
    let report = SanitizerReport::parse(&report_text);
    assert!(report.fault_address.is_some(), "no fault address parsed");

    let lab = probe_lab(
        &target,
        &report,
        b"AAAAAAA",
        &[],
        Duration::from_secs(8),
        4096,
    )
    .unwrap();
    assert!(lab.attempted);
    assert!(lab.unpoisoned, "lab did not unpoison: {:?}", lab.notes);
    assert!(matches!(
        lab.post_redzone,
        PostRedzone::SecondCrash | PostRedzone::NoSecondCrash
    ));
}

fn tool_works(tool: &str, args: &[&str]) -> bool {
    Command::new(tool)
        .args(args)
        .output()
        .is_ok_and(|output| output.status.success())
}
