# Sanitizer fixtures

These are real captured sanitizer reports, not invented strings. They were produced with
clang/LLVM 19.1.7 on Linux x86_64 by compiling the programs in `src/` with
`-fsanitize=address` or `-fsanitize=undefined` and capturing stderr.

`capture.sh` regenerates them. The embedded absolute paths and addresses naturally change between
compiler versions and build directories; the parser tests assert structural properties and
function names, not those volatile values.

| Fixture | What it proves |
| --- | --- |
| `asan_oob_write.txt` | heap-buffer-overflow WRITE, symbolized, shadow byte `fa` |
| `asan_oob_read.txt` | heap-buffer-overflow READ, distinct from WRITE |
| `asan_uaf.txt` | heap-use-after-free with shadow byte `fd` |
| `asan_double_free.txt` | double-free classification |
| `asan_null_deref.txt` | SEGV at address 0, read access |
| `asan_wild_ptr.txt` | SEGV at a non-null wild address |
| `ubsan_overflow.txt` | UBSan signed integer overflow with a stack trace |
| `unsymbolized.txt` | ASAN built without `-g`, every frame unsymbolized |
| `mixed.txt` | symbolized caller plus an unsymbolized frame in a shared library |

The `mixed.txt` fixture is the important refusal case: the stack contains a symbolized `driver`
frame, but the top frame is not symbolized, so the crash must not be bucketed.

The `asan_uaf.txt` fixture contains `[fd]` in the shadow bytes. `asan_oob_write.txt` contains
`[fa]`. The parser must treat only `0xfd` as freed heap; `0xfb` is never a UAF marker.
