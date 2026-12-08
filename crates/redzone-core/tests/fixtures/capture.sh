#!/usr/bin/env bash
# Regenerate the sanitizer fixtures from real crashes.
#
# The committed .txt files are verbatim stderr captures from clang 19.1.7. Regenerating them on a
# different compiler or in a different directory changes embedded paths and line details, which is
# expected. Run this only when you intend to update the fixtures.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$here/src"
work="$here/work"

rm -rf "$work"
mkdir -p "$work"
cp "$source_dir"/*.c "$work"/
cd "$work"

compiler="${CC:-clang}"
symbolizer="${LLVM_SYMBOLIZER:-}"
if [[ -z "$symbolizer" ]]; then
    for candidate in llvm-symbolizer llvm-symbolizer-19 llvm-symbolizer-18; do
        if command -v "$candidate" >/dev/null 2>&1; then
            symbolizer="$(command -v "$candidate")"
            break
        fi
    done
fi
if [[ -z "$symbolizer" ]]; then
    echo "error: llvm-symbolizer not found; install LLVM or set LLVM_SYMBOLIZER" >&2
    exit 1
fi

export ASAN_SYMBOLIZER_PATH="$symbolizer"
export ASAN_OPTIONS="abort_on_error=1:symbolize=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

capture() {
    local name="$1"
    shift
    "$@" >/dev/null 2>"$here/$name.txt" || true
}

# ASAN fixtures with full debug information.
for name in asan_oob_write asan_oob_read asan_uaf asan_double_free asan_null_deref asan_wild_ptr; do
    "$compiler" -g -O0 -fno-omit-frame-pointer -fsanitize=address "$work/$name.c" -o "$work/$name"
    capture "$name" "$work/$name"
done

# UBSan fixture. -fno-sanitize-recover makes the first finding fatal.
"$compiler" -g -O0 -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize-recover=all \
    "$work/ubsan_overflow.c" -o "$work/ubsan_overflow"
capture ubsan_overflow "$work/ubsan_overflow"

# Every frame unsymbolized: build without -g.
"$compiler" -O0 -fno-omit-frame-pointer -fsanitize=address \
    "$work/unsymbolized.c" -o "$work/unsymbolized"
capture unsymbolized "$work/unsymbolized"

# Mixed: symbolized caller, unsymbolized shared library.
"$compiler" -shared -fPIC -O0 "$work/libcrash.c" -o "$work/libcrash.so"
"$compiler" -g -O0 -fno-omit-frame-pointer -fsanitize=address \
    "$work/mixed_main.c" -L"$work" -lcrash -Wl,-rpath,"$work" -o "$work/mixed"
capture mixed "$work/mixed"

echo "wrote sanitizer fixtures to $here"
