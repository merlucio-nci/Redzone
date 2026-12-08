# `nm` provenance fixtures

These are real `nm --defined-only` captures from binaries compiled with clang 19.1.7 on Linux
x86_64:

```sh
clang -g -O0 magma.c -o magma
clang -g -O0 clean.c -o clean
nm --defined-only magma > nm_magma.txt
nm --defined-only clean > nm_clean.txt
```

`magma.c` defines `magma_log` and `__magma_flag`; `clean.c` defines neither. The tests use the
captured output to prove that the tree arm recognizes both canary forms without false-flagging a
normal binary. Regenerating the captures changes addresses, which the parser intentionally ignores.
