use std::fs;
use std::path::{Path, PathBuf};

use redzone_core::{CrashGroup, TreeProvenance};

use crate::advisory::Advisory;
use crate::error::ReportError;

pub const BUNDLE_FILES: &[&str] = &[
    "advisory.md",
    "advisory.json",
    "poc.bin",
    "report.txt",
    "reproduce.sh",
];

const REPRODUCE_SCRIPT: &str = r#"#!/usr/bin/env sh
set -u

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <target-binary>" >&2
    exit 2
fi

target=$1
here=$(CDPATH= cd "$(dirname "$0")" && pwd)
report=$(mktemp)
trap 'rm -f "$report"' EXIT HUP INT TERM

ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}" \
    "$target" "$here/poc.bin" 2>"$report"
status=$?

cat "$report" >&2

if [ "$status" -eq 0 ]; then
    echo "reproducer did not crash the target" >&2
    exit 1
fi

if ! grep -Eq 'AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:' "$report"; then
    echo "target exited non-zero without a sanitizer report" >&2
    exit 1
fi

exit "$status"
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub directory: PathBuf,

    pub advisory: Advisory,

    pub files: Vec<PathBuf>,
}

pub fn write_bundle(
    target: &str,
    group: &CrashGroup<'_>,
    tree: TreeProvenance,
    output_root: &Path,
) -> Result<Bundle, ReportError> {
    write_bundle_with(target, group, tree, output_root, None)
}

pub fn write_bundle_with(
    target: &str,
    group: &CrashGroup<'_>,
    tree: TreeProvenance,
    output_root: &Path,
    minimized_input: Option<&[u8]>,
) -> Result<Bundle, ReportError> {
    let mut advisory = Advisory::draft(target, group, tree)?;
    let representative = group.representative().ok_or(ReportError::EmptyGroup)?;
    let poc = minimized_input.unwrap_or(&representative.input);
    advisory.set_input(poc, minimized_input.is_some());
    let prefix = advisory
        .stack_hash
        .get(..12)
        .unwrap_or(&advisory.stack_hash);
    let directory = output_root.join(prefix);
    fs::create_dir_all(&directory)
        .map_err(|source| ReportError::io("create bundle directory", &directory, source))?;

    let mut files = Vec::with_capacity(BUNDLE_FILES.len());

    let markdown_path = directory.join("advisory.md");
    write_file(&markdown_path, advisory.to_markdown().as_bytes())?;
    files.push(markdown_path);

    let json_path = directory.join("advisory.json");
    write_file(&json_path, advisory.to_json()?.as_bytes())?;
    files.push(json_path);

    let poc_path = directory.join("poc.bin");
    write_file(&poc_path, poc)?;
    files.push(poc_path);

    let report_path = directory.join("report.txt");
    write_file(&report_path, representative.sanitizer_report.as_bytes())?;
    files.push(report_path);

    let script_path = directory.join("reproduce.sh");
    write_file(&script_path, REPRODUCE_SCRIPT.as_bytes())?;
    make_executable(&script_path)?;
    files.push(script_path);

    Ok(Bundle {
        directory,
        advisory,
        files,
    })
}

fn write_file(path: &Path, contents: &[u8]) -> Result<(), ReportError> {
    fs::write(path, contents).map_err(|source| ReportError::io("write bundle file", path, source))
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), ReportError> {
    use std::os::unix::fs::PermissionsExt;

    let permissions = fs::Permissions::from_mode(0o755);
    fs::set_permissions(path, permissions)
        .map_err(|source| ReportError::io("mark reproduce.sh executable", path, source))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), ReportError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    use redzone_core::hash::stack_hash;
    use redzone_core::{Crash, SanitizerReport, group_crashes};

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    const UAF: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_uaf.txt"
    ));
    const UNSYMBOLIZED: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/unsymbolized.txt"
    ));

    const TARGET_SOURCE: &str = r"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) void oob_write(uint8_t *buf, size_t n) {
    for (size_t i = 0; i <= n; i++) {
        buf[i] = (uint8_t)i;
    }
}

int main(void) {
    uint8_t *buf = malloc(16);
    if (buf == NULL) {
        return 2;
    }
    memset(buf, 0, 16);
    oob_write(buf, 16);
    free(buf);
    return 0;
}
";

    fn crash(raw: &str) -> Crash {
        let report = SanitizerReport::parse(raw);
        Crash {
            id: 1,
            campaign_id: 1,
            input: b"seed".to_vec(),
            sanitizer_report: raw.to_owned(),
            stack_hash: stack_hash(&report),
        }
    }

    #[test]
    fn writes_required_files_and_marks_script_executable() {
        let crashes = vec![crash(OOB_WRITE)];
        let groups = group_crashes(&crashes);
        let directory = tempfile::tempdir().unwrap();
        let output_root = directory.path().join("bundles");
        let bundle =
            write_bundle("libpng", &groups[0], TreeProvenance::Field, &output_root).unwrap();

        assert_eq!(bundle.files.len(), BUNDLE_FILES.len());
        for name in BUNDLE_FILES {
            assert!(bundle.directory.join(name).is_file(), "missing {name}");
        }
        assert_eq!(
            bundle.directory.file_name().unwrap().to_string_lossy(),
            bundle.advisory.stack_hash[..12]
        );
        assert_eq!(fs::read(bundle.directory.join("poc.bin")).unwrap(), b"seed");
        assert_eq!(
            fs::read_to_string(bundle.directory.join("report.txt")).unwrap(),
            OOB_WRITE
        );
        assert!(
            fs::read_to_string(bundle.directory.join("advisory.md"))
                .unwrap()
                .contains("Affected versions")
        );
        let json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle.directory.join("advisory.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(json["schema_version"], "1.6.0");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(bundle.directory.join("reproduce.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0);
        }
    }

    #[test]
    fn writes_one_bundle_for_every_keyed_group() {
        let mut oob = crash(OOB_WRITE);
        oob.id = 1;
        let mut uaf = crash(UAF);
        uaf.id = 2;
        let crashes = [oob, uaf];
        let groups = group_crashes(&crashes);
        assert_eq!(groups.len(), 2);
        let directory = tempfile::tempdir().unwrap();
        let output_root = directory.path().join("bundles");
        for group in &groups {
            write_bundle("multi", group, TreeProvenance::Field, &output_root).unwrap();
        }
        let count = fs::read_dir(&output_root).unwrap().count();
        assert_eq!(count, 2);
    }

    #[test]
    fn unkeyed_crashes_are_not_bundled() {
        let mut report = crash(UNSYMBOLIZED);
        report.stack_hash = None;
        let crashes = [report];
        let groups = group_crashes(&crashes);
        let directory = tempfile::tempdir().unwrap();
        let error = write_bundle(
            "unkeyed",
            &groups[0],
            TreeProvenance::Field,
            &directory.path().join("bundles"),
        )
        .unwrap_err();
        assert!(matches!(error, ReportError::UnkeyedCrash { .. }));
    }

    #[test]
    fn writes_a_verified_minimized_input_and_marks_the_advisory() {
        let crashes = vec![crash(OOB_WRITE)];
        let groups = group_crashes(&crashes);
        let directory = tempfile::tempdir().unwrap();
        let output_root = directory.path().join("bundles");
        let bundle = write_bundle_with(
            "libpng",
            &groups[0],
            TreeProvenance::Field,
            &output_root,
            Some(b"min"),
        )
        .unwrap();

        assert_eq!(fs::read(bundle.directory.join("poc.bin")).unwrap(), b"min");
        assert!(bundle.advisory.minimized);
        assert_eq!(bundle.advisory.input_size, 3);
        let json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle.directory.join("advisory.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            json["database_specific"]["redzone"]["reproducer"]["minimized"],
            true
        );
        assert!(
            fs::read_to_string(bundle.directory.join("advisory.md"))
                .unwrap()
                .contains("Minimized: yes")
        );
    }

    #[test]
    fn reproduce_script_reruns_the_same_stack_hash() {
        if !clang_available() {
            eprintln!("skipping end-to-end bundle test: clang is not available");
            return;
        }
        let Some(symbolizer) = symbolizer_path() else {
            eprintln!("skipping end-to-end bundle test: llvm-symbolizer is not available");
            return;
        };

        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("target.c");
        fs::write(&source, TARGET_SOURCE).unwrap();
        let binary = workspace.path().join("target");
        let compile = Command::new("clang")
            .args(["-g", "-O0", "-fno-omit-frame-pointer", "-fsanitize=address"])
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "clang failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let first = Command::new(&binary)
            .env("ASAN_SYMBOLIZER_PATH", &symbolizer)
            .env("ASAN_OPTIONS", "abort_on_error=1:symbolize=1")
            .output()
            .unwrap();
        assert!(
            !first.status.success(),
            "target unexpectedly exited cleanly"
        );
        let report = String::from_utf8_lossy(&first.stderr).into_owned();
        let parsed = SanitizerReport::parse(&report);
        let hash = stack_hash(&parsed).expect("test target should produce a keyed crash");

        let crashes = vec![Crash {
            id: 1,
            campaign_id: 1,
            input: b"seed".to_vec(),
            sanitizer_report: report.clone(),
            stack_hash: Some(hash.clone()),
        }];
        let groups = group_crashes(&crashes);
        let bundles = workspace.path().join("bundles");
        let bundle =
            write_bundle("test-target", &groups[0], TreeProvenance::Field, &bundles).unwrap();

        let script = bundle.directory.join("reproduce.sh");
        let rerun = Command::new(&script)
            .arg(&binary)
            .env("ASAN_SYMBOLIZER_PATH", &symbolizer)
            .env("ASAN_OPTIONS", "abort_on_error=1:symbolize=1")
            .output()
            .unwrap();
        assert!(
            !rerun.status.success(),
            "reproduce.sh should propagate the sanitizer fault"
        );
        let rerun_report = String::from_utf8_lossy(&rerun.stderr);
        let rerun_parsed = SanitizerReport::parse(&rerun_report);
        assert_eq!(
            stack_hash(&rerun_parsed).as_deref(),
            Some(hash.as_str()),
            "reproducer changed the stack hash"
        );
        assert_eq!(bundle.advisory.stack_hash, hash);
        assert_eq!(fs::read(bundle.directory.join("poc.bin")).unwrap(), b"seed");
    }

    fn clang_available() -> bool {
        Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn symbolizer_path() -> Option<String> {
        [
            "/usr/bin/llvm-symbolizer-19",
            "/usr/bin/llvm-symbolizer-18",
            "/usr/bin/llvm-symbolizer",
        ]
        .iter()
        .find(|path| Path::new(path).is_file())
        .map(|path| (*path).to_owned())
    }
}
