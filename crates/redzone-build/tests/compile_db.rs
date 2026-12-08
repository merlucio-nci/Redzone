#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::process::Command;

use redzone_build::{BuildOptions, build};
use redzone_ingest::BuildSystem;

fn tool_available(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[test]
fn autotools_build_emits_compile_commands() {
    for tool in ["autoreconf", "make", "afl-clang-lto", "afl-clang-lto++"] {
        if !tool_available(tool) {
            eprintln!("skipping compile-db test: {tool} is unavailable");
            return;
        }
    }
    let source = tempfile::tempdir().unwrap();
    fs::write(
        source.path().join("configure.ac"),
        "AC_INIT([cdbtest], [1.0])\nAM_INIT_AUTOMAKE([foreign])\nAC_PROG_CC\nAC_CONFIG_FILES([Makefile])\nAC_OUTPUT\n",
    )
    .unwrap();
    fs::write(
        source.path().join("Makefile.am"),
        "bin_PROGRAMS = cdbtest\ncdbtest_SOURCES = hello.c\n",
    )
    .unwrap();
    fs::write(
        source.path().join("hello.c"),
        "#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n",
    )
    .unwrap();

    let work = tempfile::tempdir().unwrap();
    let mut options = BuildOptions::new(source.path(), work.path(), BuildSystem::Autotools);
    options.jobs = 2;
    let result = build(&options).expect("autotools build");
    let Some(path) = result.asan.compile_commands else {
        panic!("autotools build did not emit compile_commands.json");
    };
    let text = fs::read_to_string(path).unwrap();
    let commands: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
    assert!(!commands.is_empty());
    assert!(commands.iter().any(|command| {
        command["file"]
            .as_str()
            .is_some_and(|file| file.ends_with("hello.c"))
    }));
    assert!(
        commands
            .iter()
            .all(|command| { command["directory"].is_string() && command["arguments"].is_array() })
    );
}
