# REDZONE

**Keyless, coverage-guided C/C++ fuzzing pipeline and exploitability autopsy in Rust.**

[![CI](https://github.com/merlucio-nci/redzone/actions/workflows/ci.yml/badge.svg)](https://github.com/merlucio-nci/redzone/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.94%2B-orange)
![License](https://img.shields.io/badge/license-MIT-blue)
![Safety](https://img.shields.io/badge/unsafe__code-deny-brightgreen)

REDZONE takes a C or C++ source tree (or a Git commit range) and drives it through instrumentation, `libclang` attack-surface ranking, five-oracle harness verification, bounded parallel AFL++ fuzzing, deterministic crash triage and evidence-backed exploitability autopsy.

Most automated fuzzing setups break silently: harnesses compile without exercising the target, crashes get bucketed by missing symbols or severity gets guessed without proof. REDZONE enforces a hard refusal gate at every stage — **zero guessed bugs, zero unverified harnesses and zero cloud API keys required.**

---

## Core guarantees

| Guarantee | Enforcement mechanism |
| --- | --- |
| **Keyless by default** | The entire deterministic pipeline runs locally with zero external services. Optional local LLMs (Ollama or OpenAI-compatible HTTP endpoints) are loopback-only unless `--allow-remote` is explicitly passed. |
| **Five mandatory harness oracles** | No synthesized or LLM-proposed harness is accepted until it compiles and passes execution, fatal stderr filtering, inter-seed coverage divergence, novelty over a no-op baseline and LeakSanitizer/speed stability. |
| **Deterministic primitive triage** | Unsymbolized crashes are never bucketed (`stack_hash()` returns `None`). Keyed crashes map directly to concrete primitives (`oob_write`, `oob_read_info_leak`, `uaf_write`, `double_free`, `resource_exhaustion_oom`) with deterministic severity. |
| **Evidence-only autopsy** | Dossiers report ELF hardening, ASAN heap/shadow geometry, differential byte influence, DeBruijn register/stack control and call-graph reachability. No shellcode, ROP chains or weaponized payloads are ever emitted. |

---

## Pipeline and artifact contract

Every stage emits explicit, inspectable artifacts that feed the next stage through `--manifest`, `--db` or `--surface`:

```mermaid
flowchart LR
    A[Source tree or Git range] --> B[build<br/>ASAN + cmplog + native<br/>build_manifest.json + auto.dict]
    B --> C[surface<br/>libclang AST + call graph<br/>surface.json]
    C --> D[harness + verify<br/>deterministic or --llm<br/>5 runtime oracles]
    D --> E[fuzz<br/>parallel AFL++<br/>findings/ + redzone.db]
    E --> F[crashes / hangs / minimize<br/>dedup + primitive triage]
    F --> G[advisory / report / bundle<br/>Markdown + OSV + SARIF]
    F --> H[dossier<br/>Autopsy 2.0 + SVGs + GDB]
```

| Stage | Primary inputs | Primary outputs | Machine-readable flags |
| --- | --- | --- | --- |
| `build` | Local path or Git URL, `--work <DIR>` | `<WORK>/build/build_manifest.json`, `compile_commands.json`, `auto.dict`, ASAN/cmplog/native artifacts | Manifest JSON |
| `surface` | Source root, `--manifest`, optional `--header` / `--git-diff` | Ranked public API entries with transitive complexity and sink reachability | `--json` |
| `harness` | Source root, `--manifest`, `--entry <FN>`, `--out <FILE>` | `LLVMFuzzerTestOneInput` C source (or `<out>.rejected.c` on failure) | `--llm`, `--manifest` |
| `verify` | Harness `.c`, `--seeds <DIR>`, `--manifest` | Compiled `<harness>.harness` binary plus five-oracle verdict (`passed=true/false`) | `--manifest` |
| `fuzz` | `--target <BIN>`, `--seeds <DIR>`, `--findings <DIR>`, `--db <DB>` | AFL++ findings, harvested crashes in SQLite (`campaigns`, `crashes`) | `--manifest`, `--no-forkserver` |
| `hangs` | `--findings <DIR>`, `--target <BIN>` | Deduplicated hang buckets by top GDB frame (does not pollute crash DB) | `--json` |
| `crashes` / `coverage` | `--db <DB>`, `--campaign <ID>`, `--findings <DIR>` | Keyed crash groups, unkeyed crashes, primitive/severity counts, edge curve | `--json` |
| `minimize` | `--db <DB>`, `--campaign <ID>`, `--out <DIR>` | One verified minimized reproducer (`<hash>.min`) per keyed group | `--target-arg` |
| `advisory` / `report` / `bundle` | `--db <DB>`, `--campaign <ID>` | OpenSSF-style advisories, OSV JSON, SARIF 2.1.0, self-contained bundles | `--format md\|osv\|sarif` |
| `dossier` | `--db <DB>`, `--campaign <ID>`, `--target <BIN>`, `--out <DIR>` | `dossier.md`, `dossier.json`, `influence.svg`, `heap.svg`, `gdb.cmd`, `poc.bin`, `report.txt` | `dossier.json`, `--surface`, `--lab-unpoison` |
| `diff-fuzz` | Git repo, `--range <A..B>`, `--work <DIR>`, `--seeds <DIR>` | End-to-end build, diff-scoped ranking, verification, fuzzing, minimization and SARIF | `--sarif <FILE>` |

---

## Real evidence showcase

The artifacts below were produced by running REDZONE end to end on `c-ares` 1.12.0 (`CVE-2016-5180` control campaign: 111.6M executions, 128 edges, 1 keyed group). Replaying the minimized two-byte trigger (`5c 2e`, `\.`) crashes 1.12.0 with an ASAN heap-buffer-overflow write and exits `0` on fixed 1.13.0.

**1. Differential byte-influence heatmap (`influence.svg`)**
Parallel single-byte mutation probes separate the ten-byte crashing input into 8 inert bytes and the 2 crash-dependent trigger bytes (`5c 2e`, `\.`).

![c-ares influence heatmap](docs/assets/c-ares-influence.svg)

**2. ASAN heap and shadow geometry (`heap.svg`)**
Parsed directly from the sanitizer report: a write at `0x50300000005a`, 0 bytes past the end of a 26-byte `glibc tcache` allocation into the poisoned `0xfa` right redzone.

![c-ares ASAN heap and shadow geometry](docs/assets/c-ares-heap.svg)

**3. Offline loopback console (`redzone serve`)**
Renders the same immutable `redzone_monitor::Snapshot` as the CLI and TUI, showing binary hardening, severity/primitive counts (`exploitable | oob_write`), PoC hexdump and symbolized stack frames with zero external network assets.

![Offline dashboard](docs/assets/dashboard-crash.png)

---

## Quickstart

### Container (recommended)

The multi-stage [Dockerfile](Dockerfile) ships Rust 1.94.1, Clang/LLVM 19, `libclang`, AFL++ `v5.03c` and GDB, running as unprivileged user `redzone` (`uid=10001`) with `WORKDIR /work`. Both `docker` and `podman` work identically:

```sh
docker build -t redzone .
docker run --rm -v "$PWD:/work" -w /work redzone --help
```

### Native build (Linux x86-64)

Prerequisites: Rust `1.94+`, Clang/LLVM with `libclang-dev`, `afl++` (`afl-clang-lto`, `afl-fuzz`, `afl-showmap`, `afl-tmin`), `gdb`, `cmake`, `meson`/`ninja` and `autoconf`/`automake`/`libtool`.

```sh
cargo build --release -p redzone
./target/release/redzone --help
```

Verify your full local toolchain (all 9 pipeline stages on a synthetic CMake fixture) in ~30 seconds:

```sh
./scripts/e2e-smoke.sh
```

### Interactive menu

Running `redzone` with no subcommand opens the interactive terminal menu (22 guided actions with shared session paths for target, manifest, seeds, findings and database):

```sh
./target/release/redzone
```

---

## End-to-end walkthrough

This walkthrough exercises the complete pipeline against [cJSON](https://github.com/DaveGamble/cJSON) in an isolated workspace directory `WORK`:

```sh
export WORK=/tmp/redzone-cjson
mkdir -p "$WORK/seeds"
printf '{"a":1}' > "$WORK/seeds/obj.json"
printf '[1,2,3]' > "$WORK/seeds/arr.json"
printf '"hello"' > "$WORK/seeds/str.json"

git clone --depth 1 https://github.com/DaveGamble/cJSON.git "$WORK/src"

# 1. Build ASAN/UBSan + cmplog passes and optional native control binary
redzone build "$WORK/src" --work "$WORK/out" --with-native

# 2. Discover and rank public parser entry points via libclang
redzone surface "$WORK/src" \
  --manifest "$WORK/out/build/build_manifest.json" \
  --header "$WORK/src/cJSON.h" \
  --top 10 --json > "$WORK/surface.json"

# 3. Synthesize a libFuzzer-compatible C harness
redzone harness "$WORK/src" \
  --manifest "$WORK/out/build/build_manifest.json" \
  --header "$WORK/src/cJSON.h" \
  --entry cJSON_ParseWithLength \
  --out "$WORK/harness.c"

# 4. Compile and verify against all five mandatory runtime oracles
redzone verify "$WORK/harness.c" \
  --seeds "$WORK/seeds" \
  --manifest "$WORK/out/build/build_manifest.json"

# 5. Run a bounded parallel AFL++ campaign
redzone fuzz \
  --target "$WORK/harness.harness" \
  --seeds "$WORK/seeds" \
  --findings "$WORK/findings" \
  --db "$WORK/redzone.db" \
  --manifest "$WORK/out/build/build_manifest.json" \
  --duration 30 --instances 2 --target-arg @@

# 6. Inspect crash groups, hangs and coverage
redzone crashes --db "$WORK/redzone.db" --campaign 1 --findings "$WORK/findings"
redzone coverage --db "$WORK/redzone.db" --campaign 1 --findings "$WORK/findings"
redzone hangs --findings "$WORK/findings" --target "$WORK/harness.harness"
```

When a campaign finds one or more keyed crash groups (`groups >= 1`), continue with minimization, reporting and autopsy:

```sh
# 7. Minimize one verified reproducer per distinct bug
redzone minimize --db "$WORK/redzone.db" --campaign 1 --out "$WORK/minimized" --target-arg @@

# 8. Export SARIF 2.1.0, OpenSSF-style advisory and self-contained disclosure bundles
redzone report --db "$WORK/redzone.db" --campaign 1 --format sarif --out "$WORK/report.sarif"
redzone advisory --db "$WORK/redzone.db" --campaign 1
redzone bundle --db "$WORK/redzone.db" --campaign 1 --out "$WORK/bundles" --minimized-dir "$WORK/minimized"

# 9. Generate Autopsy 2.0 exploitability dossiers
redzone dossier \
  --db "$WORK/redzone.db" --campaign 1 \
  --out "$WORK/dossiers" \
  --target "$WORK/harness.harness" \
  --manifest "$WORK/out/build/build_manifest.json" \
  --surface "$WORK/surface.json"

# Optional: inspect in the live TUI or loopback web console
redzone tui --db "$WORK/redzone.db" --campaign 1 --findings "$WORK/findings"
redzone serve --db "$WORK/redzone.db" --campaign 1 --findings "$WORK/findings" --bind 127.0.0.1:8080
```

### Optional local LLM synthesis loop

For complex callback or handle APIs where deterministic synthesis refuses, add `--llm` and `--seeds` to `redzone harness`. REDZONE always tries deterministic synthesis first; if it falls back to the LLM, every proposed C file is checked by a static pre-compile safety gate (blocking `main()`, process execution, sockets, filesystem mutation, `dlopen` and inline assembly) and must pass all five runtime oracles:

```sh
redzone llm --check
redzone harness "$WORK/src" \
  --manifest "$WORK/out/build/build_manifest.json" \
  --header "$WORK/src/target.h" \
  --entry complex_parse \
  --seeds "$WORK/seeds" \
  --llm --llm-model qwen2.5-coder:3b \
  --out "$WORK/harness.c"
```

### Diff-guided CI fuzzing

To fuzz only the public API surface directly or transitively affected by a Git range (such as a pull request), run `diff-fuzz`. If no public entry point reaches the changed functions, it exits `0` with a notice without wasting compute on unrelated code:

```sh
redzone diff-fuzz /path/to/repo \
  --range main..HEAD \
  --work /tmp/diff-work \
  --seeds /path/to/seeds \
  --header /path/to/repo/include/public.h \
  --duration 60 --instances 2 --max-targets 3 \
  --sarif /tmp/diff-work/redzone.sarif
```

See [.github/workflows/diff-fuzz.yml.example](.github/workflows/diff-fuzz.yml.example) for a ready-to-adapt GitHub Actions template.

---

## Command reference

| Command | Purpose |
| --- | --- |
| `redzone build <SRC> --work <DIR>` | Detect CMake/Autotools/Meson/Make, build ASAN + cmplog passes (and optional `--with-native`), write `build_manifest.json` and `auto.dict`. |
| `redzone surface <SRC> --manifest <JSON>` | Extract public entry points with `libclang`, rank by call-graph transitive complexity, sink reachability, usage mining and optional `--git-diff`. |
| `redzone harness <SRC> --manifest <JSON> --entry <FN>` | Synthesize a libFuzzer-compatible C harness; `--llm` enables the deterministic-first iterative repair loop. |
| `redzone verify <HARNESS> --seeds <DIR> --manifest <JSON>` | Compile the harness against manifest archives and run all five mandatory runtime oracles. |
| `redzone fuzz --target <BIN> --seeds <DIR> --findings <DIR> --db <DB>` | Run a bounded parallel AFL++ campaign and persist harvested crashes into SQLite. |
| `redzone corpus` / `import` / `minimize` | Distil seeds with `afl-cmin`, harvest crashes from an interrupted campaign and minimize one reproducer per keyed bug group. |
| `redzone hangs --findings <DIR> --target <BIN>` | Bucket timeout/hang inputs by top blocking GDB frame without writing non-crashes into the crash DB. |
| `redzone crashes` / `coverage` / `tui` / `serve` | Inspect keyed/unkeyed crashes, edge coverage curves, the terminal dashboard or the loopback-only HTTP console. |
| `redzone advisory` / `report` / `bundle` | Draft OpenSSF-style advisories, render Markdown/OSV/SARIF 2.1.0 and build self-contained reproduction bundles. |
| `redzone dossier --db <DB> --campaign <ID>` | Build Autopsy 2.0 dossiers: ELF hardening, heap geometry, influence heatmap, DeBruijn control, optional `--lab-unpoison` and call-graph reachability. |
| `redzone diff-fuzz <REPO> --range <A..B>` | Compose build, diff-scoped ranking, synthesis, verification, fuzzing, minimization and SARIF export for a Git range. |
| `redzone llm` | Check connectivity or query a local Ollama or OpenAI-compatible streaming endpoint. |
| `redzone bench` / `rank-eval` | Run Mann-Whitney U + A12 statistical campaign comparisons and top-K surface ranking evaluations. |

Run `redzone <subcommand> --help` for the complete flag list of any command.

---

## Interpreting verdicts and common edge cases

| Signal / condition | Meaning | Recommended action |
| --- | --- | --- |
| `verify passed=true` | The harness compiled and cleared execution, stderr, inter-seed divergence, novelty and stability. | Proceed to `redzone fuzz`. |
| `crashes=0` | The fuzzing campaign ran cleanly and observed no crashes within the time budget. | Normal outcome on hardened targets; do not treat as proof of bug absence. |
| `CallbackSignatureUnsupported` | The entry point requires function-pointer callbacks or custom I/O streams that deterministic synthesis refuses to guess. | Write a reviewed memory-backed harness or invoke `redzone harness --llm --seeds <DIR>`. |
| `not-exploitable` (`resource_exhaustion_oom`) | ASAN reported allocation exhaustion (DoS) rather than a memory-corruption primitive. | Track separately from memory corruption; verify memory limits if relevant to threat model. |
| `NOT DISCLOSABLE` | A benchmark canary (`magma_log`, `__magma_*`) or LAB-ONLY redzone unpoison output was detected. | Do not file as an external advisory; SARIF export omits non-disclosable advisories automatically. |
| AFL++ forkserver hides ASAN reports | Some targets swallow ASAN output under persistent/forkserver mode. | Pass `--no-forkserver` to `redzone fuzz`. |
| Unsymbolized crashes (`unkeyed > 0`) | Stack frames lacked symbolization (`llvm-symbolizer` missing or stripped binary). | Rebuild with debug info (`-g`) and verify `llvm-symbolizer` is on `PATH`; REDZONE refuses to bucket unkeyed crashes. |
| LSan unsupported in container | Restricted `ptrace` prevents LeakSanitizer inside unprivileged containers. | `judge_stability` degrades cleanly with a notice while keeping the timeout/speed check active. |

---

## Workspace architecture

REDZONE is organized as 14 focused Rust crates with a strict one-way dependency graph:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| **Core & Triage** | `redzone-core`, `redzone-triage`, `redzone-report` | Total ASAN/UBSan/LSan parser, SHA-256 stack hashing, SQLite store, primitive/severity classification, CWE/OSV/SARIF/bundle generation and canary guards. |
| **Build & Surface** | `redzone-ingest`, `redzone-build`, `redzone-surface` | Allowlisted source acquisition, CMake/Autotools/Meson/Make build ladder, `build_manifest.json`, `AFL_LLVM_DICT2FILE`, `libclang` AST + call graph, transitive ranking, usage mining and cache. |
| **Harness & Fuzzing** | `redzone-llm`, `redzone-harness`, `redzone-fuzz` | Loopback-first streaming LLM client, deterministic + oracle-gated agentic synthesis, static C safety gate, five runtime oracles, parallel AFL++ runner, minimization, hang bucketing and statistical benchmarks. |
| **Autopsy & Views** | `redzone-autopsy`, `redzone-monitor`, `redzone-tui`, `redzone-dashboard`, `redzone` | ELF hardening, ASAN heap/shadow SVG, parallel multi-mutation influence heatmap, DeBruijn + stack-word control prover, LAB-ONLY unpoison, immutable `Snapshot`, View Purity across CLI/TUI/HTTP console and CLI orchestration. |

Key engineering invariants verified by automated tests:

- `#![deny(unsafe_code)]`, `clippy::pedantic` with `-D warnings`, `unwrap_used = "deny"` and `expect_used = "deny"` outside tests.
- **View Purity** (`crates/redzone-monitor/tests/view_purity.rs`): `redzone-tui` and `redzone-dashboard` never parse raw reports or classify crashes; every metric is computed once inside `redzone_monitor::Snapshot`.
- **Cross-surface parity** (`crates/redzone/tests/differential.rs`): asserts that CLI, TUI and HTTP dashboard report identical severity, group and unkeyed counts for the same SQLite database.

---

## Real-world validation

| Target | Campaign | Observed result |
| --- | --- | --- |
| `c-ares` 1.12.0 (`CVE-2016-5180` control) | 111.6M executions, 90-minute plateau | Reproduced `heap-buffer-overflow-write`; minimized trigger (`\.`, 2 bytes) crashes 1.12.0 and exits `0` on fixed 1.13.0. |
| `libxml2` (upstream snapshot) | 232.6M executions, 18,339 edges | Automatic build, surface ranking, synthesis and five-oracle verification succeeded end to end; 0 crashes after plateau. |
| `libtiff` (upstream snapshot) | 92.8M + 87.2M resumed executions | Callback entry (`TIFFClientOpen`) refused as designed; manually reviewed harness found 4 `not-exploitable` OOM/allocation-exhaustion groups only. |
| Fuzzing101 lab targets | Xpdf, libexpat, libtiff, libxml2, libsndfile | Pipeline exercised end to end in an isolated lab against known-vulnerable versions; no novel memory corruption claimed. |

Full factual campaign notes and artifact details are documented in [docs/VALIDATION.md](docs/VALIDATION.md).

---

## Limitations, security and non-goals

- **Supported host**: Linux x86-64 for dynamic instrumentation, AFL++ and GDB autopsy.
- **Supported build systems**: CMake, Autotools, Meson and plain Make. Firmware images and cross-architecture emulation are out of scope.
- **No fabricated metadata**: Affected version ranges, CVSS scores and external reachability remain `unknown` unless backed by operator evidence.
- **Self-security hardening**: Git protocol/flag allowlists, `core.hooksPath=/dev/null`, dashboard CSP and loopback `Host` anti-DNS-rebinding checks, resolved-IP loopback verification for LLM endpoints, CRLF header rejection, pre-compile static C safety gate, GDB breakpoint path sanitization, SVG XML escaping and non-root container execution. See [SECURITY.md](SECURITY.md) for the full policy.
- **Authorized testing only**: Use REDZONE exclusively on systems, source trees and binaries you own or have explicit written authorization to assess.

---

## Documentation

- [docs/PROCESS.md](docs/PROCESS.md) — complete operational lifecycle from build to disclosure and release checks.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — workspace map, invariants, `build_manifest.json` schema, call-graph scoring, agentic loop and `diff-fuzz`.
- [docs/AUTOPSY.md](docs/AUTOPSY.md) — binary hardening checks, heap geometry, differential influence heatmap, DeBruijn control prover, LAB-ONLY unpoison and reachability.
- [docs/VALIDATION.md](docs/VALIDATION.md) — factual campaign notes on real open-source libraries.
- [docs/TEST_TARGETS.md](docs/TEST_TARGETS.md) — recommended first targets, lab checklist and verdict guide.
- [SECURITY.md](SECURITY.md) — authorized-use policy, non-weaponization guarantees and built-in self-security controls.

## License

MIT. See [LICENSE](LICENSE).
