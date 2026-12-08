#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;

use redzone_surface::{EntryShape, Refusal, SurfaceOptions, analyze};

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("fixture.h"),
        r"
#ifndef FIXTURE_H
#define FIXTURE_H
#include <stddef.h>

typedef struct ctx ctx;
typedef struct doc doc;
typedef size_t (*read_fn)(void *user, unsigned char *out, size_t n);

ctx *ctx_new(void);
void ctx_set_read(ctx *c, read_fn fn, void *user, void *extra);
int ctx_read(ctx *c, unsigned char *out, size_t n);
int ctx_read_png(ctx *c, unsigned char *out, size_t n);
int direct_parse(const unsigned char *data, size_t size);
doc *doc_parse(const unsigned char *data, size_t size);
void doc_free(doc *d);
int direct_with_callback(const unsigned char *data, size_t size, read_fn cb);
int topic_tokens_parse(const char *name, char ***out, int *out_len);
void topic_tokens_free(char ***out, int count);
#endif
",
    )
    .unwrap();
    fs::write(
        root.path().join("fixture.c"),
        r#"
#include "fixture.h"
#include <stdlib.h>
#include <string.h>

struct ctx {
    read_fn read;
    void *user;
    unsigned char *input;
    size_t input_size;
};

ctx *ctx_new(void) { return calloc(1, sizeof(ctx)); }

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

int ctx_read_png(ctx *c, unsigned char *out, size_t n) {
    return ctx_read(c, out, n);
}

int direct_parse(const unsigned char *data, size_t size) {
    if (data == NULL || size == 0) return -1;
    int total = 0;
    for (size_t i = 0; i < size; i++) {
        if (data[i] == 'x') total++;
    }
    return total;
}

int internal_helper(const unsigned char *data, size_t size) {
    return direct_parse(data, size);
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

void doc_free(doc *d) {
    free(d);
}

int direct_with_callback(const unsigned char *data, size_t size, read_fn cb) {
    (void)data;
    (void)size;
    (void)cb;
    return 0;
}

int topic_tokens_parse(const char *name, char ***out, int *out_len) {
    if (name == NULL || out == NULL || out_len == NULL) return -1;
    *out = calloc(1, sizeof(char *));
    if (*out == NULL) return -1;
    *out_len = 1;
    return 0;
}

void topic_tokens_free(char ***out, int count) {
    if (out == NULL || *out == NULL) return;
    for (int i = 0; i < count; i++) free((*out)[i]);
    free(*out);
    *out = NULL;
}
"#,
    )
    .unwrap();
    root
}

#[test]
fn discovers_direct_callback_and_opaque_shapes() {
    let root = fixture();
    let options = SurfaceOptions::new(root.path());
    let report = analyze(&options).unwrap();

    let direct = report
        .entries
        .iter()
        .find(|entry| entry.name == "direct_parse")
        .unwrap();
    assert_eq!(direct.shape, EntryShape::DirectBuffer);
    assert!(direct.refusal.is_none());
    assert!(
        direct
            .params
            .iter()
            .any(|param| param.canonical.contains("unsigned char"))
    );

    let callback = report
        .entries
        .iter()
        .find(|entry| entry.name == "ctx_set_read")
        .unwrap();
    assert_eq!(callback.shape, EntryShape::CallbackDriven);
    assert!(callback.callback.is_some());
    assert_eq!(callback.producer.as_ref().unwrap().name, "ctx_new");
    assert_eq!(callback.consumer.as_ref().unwrap().name, "ctx_read_png");
    assert!(callback.refusal.is_none());

    let opaque = report
        .entries
        .iter()
        .find(|entry| entry.name == "ctx_read")
        .unwrap();
    assert_eq!(opaque.shape, EntryShape::OpaqueContext);
    assert_eq!(opaque.producer.as_ref().unwrap().name, "ctx_new");
}

#[test]
fn public_header_gates_entry_points_and_producers() {
    let root = fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();

    assert_eq!(
        report.public_header.as_deref(),
        Some(root.path().join("fixture.h").as_path())
    );
    assert!(report.public_functions.iter().any(|name| name == "ctx_new"));
    assert!(!report.type_snippets.is_empty());
    assert!(
        report
            .type_snippets
            .values()
            .all(|snippet| snippet.chars().count() <= 1200)
    );

    let internal = report
        .entries
        .iter()
        .find(|entry| entry.name == "internal_helper")
        .unwrap();
    assert!(!internal.public);
    assert_eq!(internal.refusal, Some(Refusal::NotInPublicHeader));

    let direct = report
        .entries
        .iter()
        .find(|entry| entry.name == "direct_parse")
        .unwrap();
    assert!(direct.public);
    assert!(direct.refusal.is_none());

    let callback = report
        .entries
        .iter()
        .find(|entry| entry.name == "ctx_set_read")
        .unwrap();
    assert_eq!(callback.producer.as_ref().unwrap().name, "ctx_new");
}

#[test]
fn missing_compile_commands_is_untrusted_but_not_fatal() {
    let root = fixture();
    let options = SurfaceOptions::new(root.path());
    let report = analyze(&options).unwrap();
    assert!(!report.trusted);
    assert!(report.compile_commands.is_none());
    assert!(
        report
            .notices
            .iter()
            .any(|notice| format!("{:?}", notice.code).contains("MissingCompileCommands"))
    );
}

#[test]
fn git_diff_boost_is_applied_to_touched_function() {
    let root = fixture();
    let repo = root.path();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo)
        .status()
        .unwrap();
    assert!(status.success());
    for args in [
        vec!["config", "user.email", "redzone@example.invalid"],
        vec!["config", "user.name", "redzone"],
    ] {
        std::process::Command::new("git")
            .args(args)
            .current_dir(repo)
            .status()
            .unwrap();
    }
    std::process::Command::new("git")
        .args(["add", "."])
        .current_dir(repo)
        .status()
        .unwrap();
    std::process::Command::new("git")
        .args(["commit", "-qm", "initial"])
        .current_dir(repo)
        .status()
        .unwrap();
    fs::write(
        root.path().join("fixture.c"),
        fs::read_to_string(root.path().join("fixture.c"))
            .unwrap()
            .replace("int total = 0;", "int total = 1;"),
    )
    .unwrap();
    let mut options = SurfaceOptions::new(root.path());
    options.git_diff = Some("HEAD".to_owned());
    let report = analyze(&options).unwrap();
    let direct = report
        .entries
        .iter()
        .find(|entry| entry.name == "direct_parse")
        .unwrap();
    assert!(direct.git_diff_boost);
}

#[test]
fn umbrella_header_makes_included_headers_public() {
    let root = fixture();
    fs::write(
        root.path().join("umbrella.h"),
        "#ifndef UMBRELLA_H\n#define UMBRELLA_H\n#include \"fixture.h\"\n#endif\n",
    )
    .unwrap();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("umbrella.h"));
    let report = analyze(&options).unwrap();

    let direct = report
        .entries
        .iter()
        .find(|entry| entry.name == "direct_parse")
        .unwrap();
    assert!(
        direct.public,
        "function from included header must be public"
    );
    assert_ne!(direct.refusal, Some(Refusal::NotInPublicHeader));

    let internal = report
        .entries
        .iter()
        .find(|entry| entry.name == "internal_helper")
        .unwrap();
    assert!(!internal.public);
    assert_eq!(internal.refusal, Some(Refusal::NotInPublicHeader));
}

#[test]
fn return_and_output_cleanup_are_detected() {
    let root = fixture();
    let mut options = SurfaceOptions::new(root.path());
    options.public_header = Some(root.path().join("fixture.h"));
    let report = analyze(&options).unwrap();

    let parse = report
        .entries
        .iter()
        .find(|entry| entry.name == "doc_parse")
        .unwrap();
    assert_eq!(
        parse
            .return_cleanup
            .as_ref()
            .map(|cleanup| cleanup.name.as_str()),
        Some("doc_free")
    );

    let tokens = report
        .entries
        .iter()
        .find(|entry| entry.name == "topic_tokens_parse")
        .unwrap();
    assert_eq!(
        tokens
            .output_cleanup
            .as_ref()
            .map(|cleanup| cleanup.name.as_str()),
        Some("topic_tokens_free")
    );
}

#[test]
fn callback_table_entries_are_refused() {
    let root = fixture();
    let options = SurfaceOptions::new(root.path());
    let report = analyze(&options).unwrap();
    let entry = report
        .entries
        .iter()
        .find(|entry| entry.name == "direct_with_callback")
        .unwrap();
    assert!(matches!(
        entry.refusal,
        Some(Refusal::UnsupportedShape | Refusal::CallbackSignatureUnsupported)
    ));
}

#[test]
fn transitive_wrapper_outranks_standalone_formatter() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("wrapper.c"),
        r"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int deep_copy(const unsigned char *data, size_t size) {
    unsigned char *copy = malloc(size);
    if (copy == NULL) return -1;
    memcpy(copy, data, size);
    int value = copy[0];
    free(copy);
    return value;
}

static int decode_layer(const unsigned char *data, size_t size) {
    if (size == 0) return -1;
    return deep_copy(data, size);
}

int parse_doc(const unsigned char *data, size_t size) {
    if (data == NULL) return -1;
    return decode_layer(data, size);
}

int format_helper(void) {
    int total = 0;
    total += 1; total += 2; total += 3; total += 4; total += 5;
    total += 6; total += 7; total += 8; total += 9; total += 10;
    total += 11; total += 12; total += 13; total += 14; total += 15;
    total += 16; total += 17; total += 18; total += 19; total += 20;
    total += 21; total += 22; total += 23; total += 24; total += 25;
    total += 26; total += 27; total += 28; total += 29; total += 30;
    return total;
}
",
    )
    .unwrap();
    let report = analyze(&SurfaceOptions::new(root.path())).unwrap();
    let parse = report
        .entries
        .iter()
        .find(|entry| entry.name == "parse_doc")
        .unwrap();
    let helper = report
        .entries
        .iter()
        .find(|entry| entry.name == "format_helper")
        .unwrap();
    assert!(
        parse.rank < helper.rank,
        "parse_doc rank {} must beat format_helper rank {}",
        parse.rank,
        helper.rank
    );
    assert!(parse.transitive_complexity > 0.0);
    assert!(parse.reachable_sinks >= 1);
}

#[test]
fn test_translation_units_require_include_tests() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("tests")).unwrap();
    fs::write(
        root.path().join("tests/test_parser.c"),
        "#include <stddef.h>\nint test_parse(const unsigned char *data, size_t size) { return (int)size + data[0]; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("real.c"),
        "#include <stddef.h>\nint real_parse(const unsigned char *data, size_t size) { return (int)size + data[0]; }\n",
    )
    .unwrap();
    let options = SurfaceOptions::new(root.path());
    let report = analyze(&options).unwrap();
    assert!(
        !report
            .entries
            .iter()
            .any(|entry| entry.name == "test_parse")
    );
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.name == "real_parse")
    );

    let mut options = SurfaceOptions::new(root.path());
    options.include_tests = true;
    let report = analyze(&options).unwrap();
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.name == "test_parse")
    );
}

#[test]
fn transitive_git_diff_boost_reaches_callers() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("api.c");
    fs::write(
        &source,
        "#include <stddef.h>\nint inner(const unsigned char *data, size_t size) { return (int)size + data[0]; }\nint wrapper(const unsigned char *data, size_t size) { return inner(data, size); }\nint standalone(const unsigned char *data, size_t size) { return (int)size; }\n",
    )
    .unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "redzone@example.invalid"],
        vec!["config", "user.name", "redzone"],
        vec!["add", "."],
        vec!["commit", "-qm", "initial"],
    ] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(root.path())
            .status()
            .unwrap();
        assert!(status.success());
    }
    fs::write(
        &source,
        "#include <stddef.h>\nint inner(const unsigned char *data, size_t size) { return (int)size + data[0] + 1; }\nint wrapper(const unsigned char *data, size_t size) { return inner(data, size); }\nint standalone(const unsigned char *data, size_t size) { return (int)size; }\n",
    )
    .unwrap();
    let mut options = SurfaceOptions::new(root.path());
    options.git_diff = Some("HEAD".to_owned());
    let report = analyze(&options).unwrap();
    let inner = report
        .entries
        .iter()
        .find(|entry| entry.name == "inner")
        .unwrap();
    let wrapper = report
        .entries
        .iter()
        .find(|entry| entry.name == "wrapper")
        .unwrap();
    assert!(inner.git_diff_boost);
    assert!(
        wrapper
            .reasons
            .iter()
            .any(|reason| reason == "git-diff transitive boost")
    );
}

#[test]
fn surface_cache_round_trips() {
    let root = fixture();
    let cache = root.path().join("surface-cache.json");
    let mut options = SurfaceOptions::new(root.path());
    options.cache = Some(cache.clone());
    let first = analyze(&options).unwrap();
    assert!(cache.is_file());
    let second = analyze(&options).unwrap();
    assert_eq!(first.entries.len(), second.entries.len());
    assert_eq!(first.entries[0].name, second.entries[0].name);
}
