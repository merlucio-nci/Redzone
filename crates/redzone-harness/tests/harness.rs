#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use redzone_harness::{
    HarnessCompileOptions, HarnessOptions, OracleOptions, compile_harness, select_entry,
    synthesize, verify_source,
};
use redzone_surface::{SurfaceOptions, analyze};

const HEADER: &str = r"
#ifndef FIXTURE_H
#define FIXTURE_H
#include <stddef.h>
#include <setjmp.h>

typedef struct ctx ctx;
typedef struct doc doc;
typedef size_t (*read_fn)(void *user, unsigned char *out, size_t n);
jmp_buf *ctx_jmpbuf(ctx *c);
#define FIXTURE_JMPBUF(c) (*ctx_jmpbuf(c))

ctx *ctx_new(void);
void ctx_free(ctx *c);
void ctx_set_read(ctx *c, read_fn fn, void *user, void *extra);
int ctx_read(ctx *c, unsigned char *out, size_t n);
int direct_parse(const unsigned char *data, size_t size);
int make_query(const char *name, unsigned char **out, int *out_len);
doc *doc_parse(const unsigned char *data, size_t size);
void doc_free(doc *d);
int topic_tokens_parse(const char *name, char ***out, int *count);
void topic_tokens_free(char ***out, int count);
int query_like(const char *name, int dnsclass, int type, unsigned short id, int rd,
               unsigned char **out, int *out_len, int max_udp_size);
#endif
";

const SOURCE: &str = r#"
#include "fixture.h"
#include <stdlib.h>
#include <string.h>

struct ctx {
    jmp_buf env;
    read_fn read;
    void *user;
    unsigned char *input;
    size_t input_size;
};

jmp_buf *ctx_jmpbuf(ctx *c) { return &c->env; }

ctx *ctx_new(void) { return calloc(1, sizeof(ctx)); }

void ctx_free(ctx *c) { free(c); }

void ctx_set_read(ctx *c, read_fn fn, void *user, void *extra) {
    if (c == NULL) return;
    c->read = fn;
    c->user = user;
    (void)extra;
}

int ctx_read(ctx *c, unsigned char *out, size_t n) {
    if (c == NULL || c->read == NULL) return -1;
    if (n > c->input_size) n = c->input_size;
    return (int)c->read(c->user, out, n);
}

int direct_parse(const unsigned char *data, size_t size) {
    if (data == NULL || size == 0) return -1;
    int total = 0;
    if (data[0] == 'A') total += 1;
    if (data[0] == 'B') total += 2;
    if (size > 1 && data[1] == 'C') total += 3;
    for (size_t i = 0; i < size; i++) {
        if (data[i] == 'x') total++;
    }
    return total;
}

int make_query(const char *name, unsigned char **out, int *out_len) {
    size_t n = strlen(name);
    *out = malloc(n + 1);
    if (*out == NULL) return -1;
    memcpy(*out, name, n + 1);
    *out_len = (int)n;
    return 0;
}

struct doc {
    int value;
};

doc *doc_parse(const unsigned char *data, size_t size) {
    if (data == NULL || size == 0) return NULL;
    doc *result = calloc(1, sizeof(doc));
    if (result != NULL) result->value = data[0];
    return result;
}

void doc_free(doc *d) { free(d); }

int topic_tokens_parse(const char *name, char ***out, int *count) {
    if (name == NULL || out == NULL || count == NULL) return -1;
    *out = calloc(1, sizeof(char *));
    if (*out == NULL) return -1;
    *count = 1;
    return 0;
}

void topic_tokens_free(char ***out, int count) {
    if (out == NULL || *out == NULL) return;
    for (int i = 0; i < count; i++) free((*out)[i]);
    free(*out);
    *out = NULL;
}

int query_like(const char *name, int dnsclass, int type, unsigned short id, int rd,
               unsigned char **out, int *out_len, int max_udp_size) {
    (void)dnsclass;
    (void)type;
    (void)id;
    (void)rd;
    (void)max_udp_size;
    if (name == NULL || out == NULL || out_len == NULL) return -1;
    size_t n = strlen(name);
    *out = malloc(n + 1);
    if (*out == NULL) return -1;
    memcpy(*out, name, n + 1);
    *out_len = (int)n;
    return 0;
}
"#;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn build_fixture() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("fixture.h"), HEADER).unwrap();
    fs::write(root.path().join("fixture.c"), SOURCE).unwrap();
    let object = root.path().join("fixture.o");
    let status = Command::new("afl-clang-lto")
        .args(["-g", "-O1", "-fsanitize=address,undefined", "-c"])
        .arg(root.path().join("fixture.c"))
        .arg("-o")
        .arg(&object)
        .status()
        .unwrap();
    assert!(status.success());
    let library = root.path().join("libfixture.a");
    let status = Command::new("ar")
        .arg("rcs")
        .arg(&library)
        .arg(&object)
        .status()
        .unwrap();
    assert!(status.success());
    (root, library)
}

fn write_seeds(root: &Path) -> PathBuf {
    let seeds = root.join("seeds");
    fs::create_dir_all(&seeds).unwrap();
    for (name, bytes) in [
        ("a", b"A".as_slice()),
        ("b", b"B".as_slice()),
        ("c", b"ABC".as_slice()),
        ("d", b"xxxx".as_slice()),
    ] {
        fs::write(seeds.join(name), bytes).unwrap();
    }
    seeds
}

#[test]
fn direct_harness_passes_all_five_oracles() {
    if !tool_available("afl-clang-lto") || !tool_available("afl-showmap") {
        eprintln!("skipping harness oracle test: AFL++ tools are not available");
        return;
    }
    let (root, library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("direct_parse")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(!harness.source.contains("int main"));
    assert!(harness.source.contains("LLVMFuzzerTestOneInput"));

    let harness_path = root.path().join("harness.c");
    fs::write(&harness_path, harness.source).unwrap();
    let seeds = write_seeds(root.path());
    let mut compile = HarnessCompileOptions::new(root.path().join("harness"));
    compile.include_dirs.push(root.path().to_path_buf());
    compile.libraries.push(library);
    let mut oracle = OracleOptions::new(seeds);
    oracle.env = vec![
        ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
        (
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
            "1".to_owned(),
        ),
        (
            "ASAN_OPTIONS".to_owned(),
            "detect_leaks=0:abort_on_error=1:symbolize=1".to_owned(),
        ),
        (
            "UBSAN_OPTIONS".to_owned(),
            "print_stacktrace=1:halt_on_error=1".to_owned(),
        ),
    ];
    let verification = verify_source(&harness_path, &compile, &oracle).unwrap();
    assert!(verification.passed, "{verification:#?}");
    assert_eq!(verification.oracles.len(), 5);
    assert!(
        verification
            .oracles
            .iter()
            .any(|oracle| oracle.name == "judge_stability")
    );
}

#[test]
fn output_pointer_and_text_harness_is_synthesized() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping output-pointer harness test: afl-clang-lto is not available");
        return;
    }
    let (root, library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("make_query")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(harness.source.contains("char *redzone_text0"));
    assert!(harness.source.contains("unsigned char * redzone_out1"));
    assert!(harness.source.contains("int redzone_out_len2"));
    assert!(harness.source.contains("&redzone_out1"));
    assert!(harness.source.contains("&redzone_out_len2"));
    assert!(harness.source.contains("free(redzone_text0)"));
    let harness_path = root.path().join("output_harness.c");
    fs::write(&harness_path, harness.source).unwrap();
    let mut compile = HarnessCompileOptions::new(root.path().join("output_harness"));
    compile.include_dirs.push(root.path().to_path_buf());
    compile.libraries.push(library);
    assert!(compile_harness(&harness_path, &compile).is_ok());
}

#[test]
fn scalar_integers_are_not_passed_the_input_size() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping scalar-integer harness test: afl-clang-lto is not available");
        return;
    }
    let (root, _library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("query_like")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(harness.source.contains("char *redzone_text0"));
    assert!(
        !harness.source.contains("query_like(redzone_text0, size"),
        "dnsclass must not receive the input size:\n{}",
        harness.source
    );
    assert!(
        harness
            .source
            .contains("query_like(redzone_text0, 0, 0, 0, 0,"),
        "scalar integers must stay zero:\n{}",
        harness.source
    );
}

#[test]
fn cleanup_is_emitted_when_a_matching_free_exists() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping cleanup harness test: afl-clang-lto is not available");
        return;
    }
    let (root, _library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("ctx_read")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(harness.source.contains("ctx_free(redzone_ctx);"));
}

#[test]
fn callback_harness_compiles_without_main() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping callback harness test: afl-clang-lto is not available");
        return;
    }
    let (root, library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("ctx_set_read")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(harness.source.contains("redzone_callback"));
    assert!(
        harness
            .source
            .contains("setjmp(FIXTURE_JMPBUF(redzone_ctx))")
    );
    assert!(!harness.source.contains("int main"));
    let harness_path = root.path().join("callback_harness.c");
    fs::write(&harness_path, harness.source).unwrap();
    let mut compile = HarnessCompileOptions::new(root.path().join("callback_harness"));
    compile.include_dirs.push(root.path().to_path_buf());
    compile.libraries.push(library);
    let result = compile_harness(&harness_path, &compile).unwrap();
    assert!(result.output.is_file());
}

#[test]
fn old_style_jmpbuf_field_is_detected() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping old-jmpbuf test: afl-clang-lto is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("old.h"),
        r"
#ifndef OLD_H
#define OLD_H
#include <stddef.h>
#include <setjmp.h>
typedef struct old_ctx {
    jmp_buf jmpbuf;
} old_ctx;
old_ctx *old_new(void);
int old_read(old_ctx *c, const unsigned char *data, size_t size);
#endif
",
    )
    .unwrap();
    fs::write(
        root.path().join("old.c"),
        r#"
#include "old.h"
#include <stdlib.h>
old_ctx *old_new(void) { return calloc(1, sizeof(old_ctx)); }
int old_read(old_ctx *c, const unsigned char *data, size_t size) {
    if (c == NULL || data == NULL) return -1;
    if (setjmp(c->jmpbuf) != 0) return -2;
    return size > 0 ? data[0] : 0;
}
"#,
    )
    .unwrap();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("old.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("old_read")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("old.h"))).unwrap();
    assert!(harness.source.contains("setjmp(redzone_ctx->jmpbuf)"));
}

#[test]
fn explicit_cleanup_and_jmpbuf_overrides_are_used() {
    if !tool_available("afl-clang-lto") {
        eprintln!("skipping override test: afl-clang-lto is not available");
        return;
    }
    let (root, _library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("ctx_read")).unwrap();
    let mut harness_options = HarnessOptions::new(root.path().join("fixture.h"));
    harness_options.cleanup = Some("custom_cleanup".to_owned());
    harness_options.jmpbuf = Some("redzone_ctx->custom_jmpbuf".to_owned());
    let harness = synthesize(entry, &harness_options).unwrap();
    assert!(harness.source.contains("custom_cleanup(redzone_ctx);"));
    assert!(
        harness
            .source
            .contains("setjmp(redzone_ctx->custom_jmpbuf)")
    );
}

#[test]
fn return_cleanup_is_emitted() {
    let (root, _library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("doc_parse")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(harness.source.contains("doc * redzone_result = doc_parse"));
    assert!(
        harness
            .source
            .contains("if (redzone_result != NULL) { doc_free(redzone_result); }")
    );
}

#[test]
fn output_cleanup_is_emitted() {
    let (root, _library) = build_fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();
    let entry = select_entry(&report, Some("topic_tokens_parse")).unwrap();
    let harness = synthesize(entry, &HarnessOptions::new(root.path().join("fixture.h"))).unwrap();
    assert!(
        harness
            .source
            .contains("topic_tokens_free(&redzone_out1, redzone_out_len2)")
    );
    assert!(!harness.source.contains("free(redzone_out1)"));
}

#[test]
fn cpp_harness_compiles_with_cpp_noop_baseline() {
    if !tool_available("afl-clang-lto++") {
        eprintln!("skipping C++ harness test: afl-clang-lto++ is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let harness = root.path().join("harness.cc");
    fs::write(
        &harness,
        "#include <cstdint>\n#include <cstddef>\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { volatile uint8_t v = size > 0 ? data[0] : 0; (void)v; return 0; }\n",
    )
    .unwrap();
    let seeds = root.path().join("seeds");
    fs::create_dir(&seeds).unwrap();
    for (name, bytes) in [("a", "a"), ("b", "bb"), ("c", "ccc")] {
        fs::write(seeds.join(name), bytes).unwrap();
    }
    let mut compile = HarnessCompileOptions::new(root.path().join("harness"));
    compile.compiler = PathBuf::from("afl-clang-lto++");
    let verification = verify_source(&harness, &compile, &OracleOptions::new(&seeds)).unwrap();
    assert_eq!(verification.coverage.len(), 3);
}
