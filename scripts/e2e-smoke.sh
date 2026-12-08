#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
BIN=${REDZONE_BIN:-"$ROOT/target/debug/redzone"}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/redzone-e2e.XXXXXX")
KEEP=${REDZONE_KEEP:-0}

cleanup() {
    if [ "$KEEP" != "1" ]; then
        rm -rf "$TMP"
    else
        echo "artifacts kept at: $TMP"
    fi
}
trap cleanup EXIT

fail() {
    echo "E2E FAILED: $*" >&2
    exit 1
}

for tool in afl-clang-lto afl-fuzz afl-showmap afl-tmin cmake; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done
if [ ! -x "$BIN" ]; then
    echo "building redzone..."
    (cd "$ROOT" && cargo build -p redzone)
fi
[ -x "$BIN" ] || fail "redzone binary not found at $BIN"

SRC="$TMP/src"
WORK="$TMP/work"
FINDINGS="$TMP/findings"
DB="$TMP/redzone.db"
mkdir -p "$SRC/seeds" "$SRC/cmake"

cat > "$SRC/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.16)
project(crashfixture C)
add_library(crashfixture STATIC parse.c)
target_include_directories(crashfixture PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
CMAKE

cat > "$SRC/crashfixture.h" <<'HEADER'
#ifndef CRASHFIXTURE_H
#define CRASHFIXTURE_H
#include <stddef.h>

int crash_parse(const unsigned char *data, size_t size);

#endif
HEADER

cat > "$SRC/parse.c" <<'SOURCE'
#include "crashfixture.h"
#include <stdlib.h>
#include <string.h>

int crash_parse(const unsigned char *data, size_t size) {
    if (size >= 4 && data[0] == 'C' && data[1] == 'R' && data[2] == 'S' && data[3] == 'H') {
        if (size > 4) {
            unsigned char *buffer = malloc(4);
            if (buffer == NULL) return -1;
            memcpy(buffer, data, size);
            int result = buffer[0];
            free(buffer);
            return result;
        }
        return 1;
    }
    if (size > 0 && data[0] == 'A') return 2;
    if (size > 0 && data[0] == 'B') return 3;
    return 0;
}
SOURCE

printf 'CRSH' > "$SRC/seeds/crsh"
printf 'AAAA' > "$SRC/seeds/a"
printf 'BBBB' > "$SRC/seeds/b"
printf 'CCCC' > "$SRC/seeds/c"

echo "== 1/9 build =="
"$BIN" build "$SRC" --work "$WORK" | tee "$TMP/build.log"
CCDB="$WORK/build/cmake-asan/compile_commands.json"
LIB="$WORK/build/cmake-asan/libcrashfixture.a"
MANIFEST="$WORK/build/build_manifest.json"
[ -f "$CCDB" ] || fail "compile database missing"
[ -f "$LIB" ] || fail "instrumented archive missing"
[ -f "$MANIFEST" ] || fail "build manifest missing"

echo "== 2/9 surface =="
"$BIN" surface "$SRC" --compile-commands "$CCDB" --header "$SRC/crashfixture.h" \
    --manifest "$MANIFEST" | tee "$TMP/surface.log"
grep -q 'trusted=true' "$TMP/surface.log" || fail "surface was not trusted"
grep -q 'crash_parse' "$TMP/surface.log" || fail "crash_parse was not discovered"

echo "== 3/9 harness =="
"$BIN" harness "$SRC" --compile-commands "$CCDB" --header "$SRC/crashfixture.h" \
    --manifest "$MANIFEST" --entry crash_parse --out "$TMP/harness.c"
grep -q 'LLVMFuzzerTestOneInput' "$TMP/harness.c" || fail "harness entry point missing"
if grep -q 'int main' "$TMP/harness.c"; then fail "harness defines main"; fi

echo "== 4/9 verify five oracles =="
"$BIN" verify "$TMP/harness.c" --seeds "$SRC/seeds" --include "$SRC" \
    --library "$LIB" --manifest "$MANIFEST" | tee "$TMP/verify.log"
grep -q 'passed=true' "$TMP/verify.log" || fail "harness oracles failed"
grep -q 'judge_stability' "$TMP/verify.log" || fail "stability oracle missing"

echo "== 5/9 fuzz =="
"$BIN" fuzz --target "$TMP/harness.harness" --seeds "$SRC/seeds" \
    --findings "$FINDINGS" --db "$DB" --duration 20 --instances 1 \
    --target-arg @@ --manifest "$MANIFEST" | tee "$TMP/fuzz.log"
"$BIN" crashes --db "$DB" --campaign 1 --findings "$FINDINGS" | tee "$TMP/crashes.log"
grep -q 'groups=1' "$TMP/crashes.log" || fail "no crash group was persisted"

echo "== 6/9 minimize =="
"$BIN" minimize --db "$DB" --campaign 1 --out "$TMP/minimized" --target-arg @@ \
    | tee "$TMP/minimize.log"
grep -q 'minimized=1' "$TMP/minimize.log" || fail "crash was not minimized"

echo "== 7/9 advisory and SARIF =="
"$BIN" advisory --db "$DB" --campaign 1 > "$TMP/advisory.md"
grep -q 'CWE-787' "$TMP/advisory.md" || fail "CWE-787 missing from advisory"
"$BIN" report --db "$DB" --campaign 1 --format sarif --out "$TMP/report.sarif"
grep -q '"version": "2.1.0"' "$TMP/report.sarif" || fail "SARIF 2.1.0 missing"

echo "== 8/9 bundle and reproduce =="
"$BIN" bundle --db "$DB" --campaign 1 --out "$TMP/bundles" \
    --minimized-dir "$TMP/minimized" | tee "$TMP/bundle.log"
SCRIPT=$(find "$TMP/bundles" -name reproduce.sh | head -1)
[ -n "$SCRIPT" ] || fail "reproduce.sh was not written"
grep -q 'minimized=true' "$TMP/bundle.log" || fail "bundle did not use minimized input"
set +e
"$SCRIPT" "$TMP/harness.harness" > "$TMP/reproduce.out" 2> "$TMP/reproduce.err"
STATUS=$?
set -e
[ "$STATUS" -ne 0 ] || fail "reproduce.sh exited zero"
grep -q 'AddressSanitizer' "$TMP/reproduce.err" || fail "reproduce.sh produced no sanitizer report"

echo "== 9/9 autopsy dossier =="
"$BIN" dossier --db "$DB" --campaign 1 --out "$TMP/dossier" --max-probes 8 \
    --target "$TMP/harness.harness" --manifest "$MANIFEST" | tee "$TMP/dossier.log"
DOSSIER_MD=$(find "$TMP/dossier" -name dossier.md | head -1)
[ -n "$DOSSIER_MD" ] || fail "dossier.md was not written"
grep -q 'Binary hardening' "$DOSSIER_MD" || fail "hardening section missing from dossier"
grep -q 'Heap geometry' "$DOSSIER_MD" || fail "heap section missing from dossier"
grep -q 'Input influence' "$DOSSIER_MD" || fail "influence section missing from dossier"
DOSSIER_DIR=$(dirname "$DOSSIER_MD")
for artifact in dossier.json gdb.cmd influence.svg heap.svg poc.bin report.txt; do
    [ -f "$DOSSIER_DIR/$artifact" ] || fail "missing dossier artifact: $artifact"
done

echo
echo "E2E PASS"
echo "  crash campaign: $(grep 'crashes: harvested' "$TMP/fuzz.log")"
echo "  stack hash: $(grep -o 'hash=[0-9a-f]*' "$TMP/fuzz.log" | head -1)"
echo "  bundle: $(find "$TMP/bundles" -mindepth 1 -maxdepth 1 -type d | head -1)"
echo "  reproducer exit: $STATUS (AddressSanitizer heap-buffer-overflow)"
