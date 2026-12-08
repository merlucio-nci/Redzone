# Operational Process

This document walks through the complete REDZONE lifecycle. Every step is deterministic unless an LLM is explicitly enabled. All commands are safe to run from the repository root; replace paths as needed.

## 1. Source acquisition and build

```sh
redzone build <SOURCE> --work <WORK> [--target <TARGET>] [--with-native]
```

- A local path is canonicalized; a Git URL must pass the allowlist (`https`, `http`, `ssh`, `git` or SCP-style `user@host:path`).
- The build ladder detects CMake, Autotools, Meson or plain Make.
- It produces an ASAN/UBSan/AFL++ LTO pass and a cmplog pass. `--with-native` adds a control build without sanitizers.
- `<WORK>/build/build_manifest.json` records the source root, build system, ASAN compile database, include directories, artifacts, auto dictionary and sanitizer exclusions.
- `AFL_LLVM_DICT2FILE` writes `<WORK>/build/auto.dict`; malformed or duplicate lines are removed and an empty dictionary becomes `null`.
- Build logs live under `<WORK>/build/logs/` and are the first place to inspect a failed pass.

## 2. Surface discovery and ranking

```sh
redzone surface <SOURCE> --manifest <WORK>/build/build_manifest.json --header <PUBLIC_HEADER> --top 20
```

The libclang pass performs one AST walk per translation unit and records, per function:

- formal parameters and their roles;
- cyclomatic complexity;
- callees and direct memory-sink calls;
- public-header type declarations, bounded per type.

The call graph computes depth-weighted transitive complexity, reachable functions and reachable sinks. Ranking combines the entry shape, transitive complexity, reachability, sinks, parser-name affinity, excessive `Other` arguments and a direct (`+30`) or transitive (`+20`) Git-diff boost. Test/example translation units are excluded unless `--include-tests` is passed. `--cache` stores a SHA-256-keyed report; when `--manifest` is present the cache defaults to the manifest work directory.

## 3. Harness synthesis and verification

```sh
redzone harness <SOURCE> --manifest <WORK>/build/build_manifest.json --header <PUBLIC_HEADER> --entry <NAME> --out <HARNESS>
redzone verify <HARNESS> --seeds <SEEDS> --manifest <WORK>/build/build_manifest.json
```

Deterministic synthesis refuses unsized buffers, producerless opaque contexts, callback tables and non-public entries. The verifier compiles the harness against the manifest's static archives and include directories and runs five oracles:

1. `judge_execution` — every valid seed exits successfully.
2. `judge_stderr` — valid seeds do not emit fatal rejection messages.
3. `judge_inter_seed_divergence` — at least three valid seeds produce distinct edge counts.
4. `judge_novelty` — the harness beats a no-op baseline's edge count.
5. `judge_stability` — five LeakSanitizer-enabled invocations finish under five seconds without leaks; unsupported LSan environments degrade gracefully with a notice.

A harness that fails any oracle is not accepted.

### Optional agentic loop

```sh
redzone harness <SOURCE> --llm --seeds <SEEDS> --manifest <WORK>/build/build_manifest.json \
  --header <PUBLIC_HEADER> --entry <NAME> --out <HARNESS>
```

1. The deterministic attempt runs first. If it passes, no LLM call is made.
2. Otherwise the loop assembles the signature, type snippets, real test/example usage, the previous candidate and the exact compiler/oracle diagnostic into a prompt capped below 8 KB.
3. The candidate passes a static pre-compile safety gate: no `main()`, process execution, sockets, file removal, permission changes, dynamic loading or inline assembly.
4. The candidate is compiled and run through all five oracles.
5. A verified candidate is written to `--out`. If every iteration fails, the last candidate is written to `<out>.rejected.c`, the full per-attempt trace is printed and the command exits non-zero.

## 4. Fuzzing and hang triage

```sh
redzone fuzz --target <HARNESS_BINARY> --seeds <SEEDS> --findings <FINDINGS> --db <DB> \
  --duration 60 --instances 2 --target-arg @@ --manifest <WORK>/build/build_manifest.json
redzone hangs --findings <FINDINGS> --target <HARNESS_BINARY> [--json]
```

- Instances are bounded by the operator and the host's memory envelope.
- Crashes are replayed and persisted; unsymbolized crashes remain unkeyed rather than being bucketed.
- `hangs` buckets inputs by the top GDB frame (or `unsymbolized-hang`) without inserting non-crashes into the database.
- `corpus` distils seeds with `afl-cmin`; `import` harvests a killed campaign; `minimize` produces one verified reproducer per keyed group.

## 5. Triage, reports and disclosure bundles

```sh
redzone crashes --db <DB> --campaign <ID> --findings <FINDINGS>
redzone report --db <DB> --campaign <ID> --format sarif --out report.sarif
redzone advisory --db <DB> --campaign <ID>
redzone bundle --db <DB> --campaign <ID> --out bundles --minimized-dir minimized
```

Severity is deterministic: write OOB/UAF primitives are Exploitable, read-only OOB/UAF primitives are InfoLeak, allocation exhaustion is NotExploitable and double-free/invalid-free are at least ProbablyExploitable. CWE mappings cover OOB read (125), OOB write (787), UAF (416), double free (415) and allocation exhaustion (789). SARIF uses `error` for exploitable, `warning` for info leaks and `note` for non-exploitable or unknown findings. Non-disclosable advisories are omitted from SARIF.

## 6. Autopsy 2.0

```sh
redzone dossier --db <DB> --campaign <ID> --out dossiers \
  --target <DETECTION_TARGET> --control-target <NATIVE_TARGET> --surface surface.json --lab-unpoison
```

The dossier contains:

- ELF hardening: PIE, NX, canary, RELRO, FORTIFY, CET, RPATH/RUNPATH, stripped;
- ASAN heap geometry and shadow map;
- a parallel differential influence heatmap (`address_control`, `layout_shift`, `crash_dependency`, `path_divergence`, `inert`);
- direct and DeBruijn-guided register/pointer control evidence, including stack words;
- LAB-ONLY redzone unpoison evidence with a dynamic ASAN shadow offset;
- call-graph reachability from public API entries.

Artifacts: `dossier.md`, `dossier.json`, `gdb.cmd`, `lab-gdb.cmd` (when requested), `influence.svg`, `heap.svg`, `poc.bin`, `report.txt`.

## 7. Diff-guided CI fuzzing

```sh
redzone diff-fuzz <REPO> --range <BASE..HEAD> --work <WORK> --seeds <SEEDS> \
  --header <PUBLIC_HEADER> --duration 60 --instances 2 --max-targets 3 --sarif out.sarif
```

The command builds the range, ranks public entries that are directly or transitively reachable from the changed functions, synthesizes and verifies at most `--max-targets` harnesses, splits the duration across them, persists crashes, minimizes and writes one combined SARIF report. If no public entry reaches the diff, it exits 0 with a notice and does not fuzz unrelated code.

## 8. Release verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/e2e-smoke.sh
podman build -t redzone .
podman run --rm redzone --help
podman run --rm --entrypoint id redzone
git grep -nE '^\s*(//|/\*)' crates/
```

The comment scan must return zero matches and the repository hygiene scan must report no legacy names or personal paths. The tracked repository must remain below 5 MB excluding `target/` and `.git/`.
