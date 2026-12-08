#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::process::Command;

fn git(repo: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

const SAFE_SOURCE: &str = "#include \"api.h\"\n\nstatic int internal(const unsigned char *data, size_t size) {\n    if (size == 0) return 0;\n    if (data[0] == 'A') return 1;\n    if (data[0] == 'C') {\n        volatile int value = 0;\n        if (size > 1 && data[1]) value++;\n        if (size > 2 && data[2]) value++;\n        return value + 3;\n    }\n    if (data[0] == 'D') {\n        volatile int value = 0;\n        for (size_t i = 0; i < size; i++) value += data[i];\n        return value + 4;\n    }\n    return 0;\n}\n\nint parse_doc(const unsigned char *data, size_t size) {\n    return internal(data, size);\n}\n";

const VULNERABLE_SOURCE: &str = "#include \"api.h\"\n#include <stdlib.h>\n#include <string.h>\n\nstatic int internal(const unsigned char *data, size_t size) {\n    if (size == 0) return 0;\n    if (data[0] == 'B') {\n        unsigned char *buffer = malloc(2);\n        if (buffer != NULL) {\n            memcpy(buffer, data, size);\n            volatile unsigned char observed = buffer[size - 1];\n            free(buffer);\n            return observed + 2;\n        }\n        return 2;\n    }\n    if (data[0] == 'A') return 1;\n    if (data[0] == 'C') {\n        volatile int value = 0;\n        if (size > 1 && data[1]) value++;\n        if (size > 2 && data[2]) value++;\n        return value + 3;\n    }\n    if (data[0] == 'D') {\n        volatile int value = 0;\n        for (size_t i = 0; i < size; i++) value += data[i];\n        return value + 4;\n    }\n    return 0;\n}\n\nint parse_doc(const unsigned char *data, size_t size) {\n    return internal(data, size);\n}\n";

#[test]
fn diff_fuzz_builds_ranks_verifies_and_fuzzes_a_git_range() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.16)\nproject(difffixture C)\nadd_library(difffixture STATIC api.c)\ntarget_include_directories(difffixture PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})\n",
    )
    .unwrap();
    fs::write(
        root.path().join("api.h"),
        "#ifndef API_H\n#define API_H\n#include <stddef.h>\nint parse_doc(const unsigned char *data, size_t size);\n#endif\n",
    )
    .unwrap();
    fs::write(root.path().join("api.c"), SAFE_SOURCE).unwrap();
    git(root.path(), &["init", "-q"]);
    git(
        root.path(),
        &["config", "user.email", "redzone@example.invalid"],
    );
    git(root.path(), &["config", "user.name", "redzone"]);
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-qm", "safe"]);

    fs::write(root.path().join("api.c"), VULNERABLE_SOURCE).unwrap();
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-qm", "introduce overflow"]);

    let seeds = root.path().join("seeds");
    fs::create_dir_all(&seeds).unwrap();
    fs::write(seeds.join("a"), b"AAA").unwrap();
    fs::write(seeds.join("c"), b"CCC").unwrap();
    fs::write(seeds.join("d"), b"DDD").unwrap();
    let work = root.path().join("work");
    let sarif = root.path().join("diff-fuzz.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_redzone"))
        .args([
            "diff-fuzz",
            root.path().to_str().unwrap(),
            "--range",
            "HEAD~1..HEAD",
            "--work",
            work.to_str().unwrap(),
            "--seeds",
            seeds.to_str().unwrap(),
            "--header",
            root.path().join("api.h").to_str().unwrap(),
            "--duration",
            "5",
            "--instances",
            "1",
            "--max-targets",
            "1",
            "--sarif",
            sarif.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "diff-fuzz failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(sarif.is_file(), "SARIF report was not written");
    let store = redzone_core::Store::open(work.join("redzone.db")).unwrap();
    let campaigns = store.campaigns().unwrap();
    assert!(!campaigns.is_empty());
    let crashes: usize = campaigns
        .iter()
        .map(|campaign| {
            store
                .crashes_for_campaign(campaign.id)
                .map(|crashes| crashes.len())
                .unwrap_or(0)
        })
        .sum();
    assert!(crashes > 0, "expected the introduced overflow to be found");
}
