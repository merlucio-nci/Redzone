# Architecture

REDZONE is a 14-crate Rust workspace. The binary is `redzone`; the crates are deliberately small and enforce a one-way dependency flow.

## Workspace map

| Crate | Responsibility | Depends on |
| --- | --- | --- |
| `redzone-core` | Sanitizer parsing, stack hashing, crash groups, SQLite store | — |
| `redzone-triage` | Deterministic severity, primitive taxonomy, near-null group policy | core |
| `redzone-report` | CWE mapping, advisories, OSV/SARIF, disclosure bundles, canary guard | core, triage |
| `redzone-fuzz` | AFL++ lifecycle, replay, dictionaries, minimization, hang triage, benchmark | core |
| `redzone-monitor` | Immutable `Snapshot`, every enum/count/notice computed once | core, triage, fuzz, autopsy |
| `redzone-tui` | Terminal view only | monitor, ratatui, thiserror |
| `redzone-dashboard` | Offline web console and JSON API only | monitor, axum, serde, serde_json, thiserror, tokio |
| `redzone-ingest` | Local/Git acquisition and build-system detection | — |
| `redzone-build` | Build ladder, compiler flags, native/cmplog passes, build manifest, auto dictionary | ingest |
| `redzone-surface` | libclang extraction, call graph, transitive ranking, usage mining, cache | clang |
| `redzone-harness` | Deterministic/agentic synthesis, compilation, five oracles | surface, llm |
| `redzone-llm` | Loopback-first Ollama/OpenAI-compatible streaming client | surface |
| `redzone-autopsy` | Hardening, heap, heatmap, control, lab, reachability, dossier rendering | core, fuzz, triage |
| `redzone` | CLI, pipeline, menu, diff-fuzz orchestration | all of the above |

## Non-negotiable invariants

- `unsafe_code = "deny"`.
- `clippy::pedantic` with `-D warnings`; `expect_used` and `unwrap_used` denied outside tests; `missing_errors_doc` and `missing_panics_doc` allowed because source comments are prohibited by project policy.
- No comments in `.rs` files under `crates/`; documentation lives in `README.md`, `SECURITY.md` and `docs/`.
- One `thiserror` error enum per crate; error messages state what failed and what to do next.
- `redzone-tui` direct dependencies remain exactly `{redzone-monitor, ratatui, thiserror}`. `redzone-dashboard` direct dependencies remain exactly `{axum, redzone-monitor, serde, serde_json, thiserror, tokio}`.
- Views never classify, deduplicate or parse raw reports. `redzone-monitor::Snapshot` owns every enum, count, primitive and notice exactly once. `crates/redzone-monitor/tests/view_purity.rs` enforces this.
- The differential test `crates/redzone/tests/differential.rs` proves CLI, TUI and Dashboard agree on every number.
- Unsymbolized crashes are never bucketed; `stack_hash()` returns `None`.
- No synthesized or LLM-proposed harness is accepted without all five runtime oracles.
- Benchmark canaries (`magma_log`, `__magma_*`) force non-disclosable advisories.
- Loopback-only defaults; remote LLM access requires explicit `--allow-remote`.
- Parallelism is bounded: influence probes and build jobs use `min(available_parallelism, 4)`; AFL instance count is operator-controlled.
- `clang` is a `!Send`/`!Sync` singleton wrapped in a process-wide mutex; extraction is single-pass, not multi-threaded `Clang::new()`.

## Sanitizer and triage model

`redzone-core` parses ASAN, UBSan and LSan output into a total `SanitizerReport`. Unknown input yields `SanitizerKind::Unknown` and `BugClass::Other("unrecognized-crash")`; it never guesses a stack.

`redzone-triage` maps reports to a `Severity` and a `Primitive`:

- `Severity`: Exploitable, ProbablyExploitable, InfoLeak, NotExploitable, Undefined, Unknown.
- `Primitive`: OobWrite, OobReadInfoLeak, UafWrite, UafReadInfoLeak, DoubleFree, InvalidFree, NullDeref, WildPointerAccess, StackExhaustion, ResourceExhaustionOom, Hang, UndefinedBehavior, Unknown.

OOB/UAF writes are Exploitable; OOB/UAF reads are InfoLeak; allocation exhaustion is NotExploitable with `ResourceExhaustionOom`; double-free and invalid-free are at least ProbablyExploitable. Group-level near-null exemption applies only when every crash is an ASAN SEGV with the same near-null offset; any inconsistency is security relevant.

## `build_manifest.json`

```json
{
  "schema_version": 1,
  "source_root": "/path/to/source",
  "work_dir": "/path/to/work/build",
  "build_system": "cmake",
  "compile_commands": "/path/to/work/build/cmake-asan/compile_commands.json",
  "include_dirs": ["/path/to/source", "/path/to/source/include"],
  "asan_artifacts": ["/path/to/libfoo.a"],
  "cmplog_artifacts": ["/path/to/libfoo.a"],
  "native_artifacts": [],
  "auto_dictionary": "/path/to/work/build/auto.dict",
  "sanitize_exclusions": []
}
```

The CLI consumes it through `--manifest`:

- `surface`: compile database and include directories.
- `harness`: compile database and include directories.
- `verify`: include directories, static `.a` archives from `asan_artifacts` and `-fno-sanitize=<check>` flags.
- `fuzz`: auto dictionary (within the four-dictionary cap) and an executable cmplog artifact when present.
- `dossier`: native control target when available.

## Call graph and transitive ranking

The libclang pass records caller-to-callee edges, local complexity and direct sink counts. `CallGraph::transitive_metrics(entry, 8)` performs BFS and accumulates `complexity / (1 + 0.35 * depth)`, reachable functions, reachable sinks and maximum depth. Ranking adds:

- base shape weight: direct buffer 100, callback 90, opaque 70, unsupported 0;
- `ln(1 + transitive_complexity) * 22`, capped at 85;
- `ln(1 + reachable_functions) * 12`, capped at 45;
- `ln(1 + reachable_sinks) * 10`, capped at 35;
- parser verb bonus (`parse`, `read`, `decode`, `load`, `open`, `unpack`, `deserialize`, `process`, `query`, `verify`, `extract`) and trivial getter/formatter penalty;
- modest excessive-`Other` parameter penalty;
- direct Git-diff boost `+30`, transitive caller boost `+20`.

`CallGraph::shortest_path` is used by Autopsy reachability and `diff-fuzz`; `callers_reaching` is used by the transitive diff boost.

## Agentic harness loop

The loop is deterministic-first:

1. If the entry is harnessable, synthesize and verify it. Stop immediately on success with zero LLM calls.
2. Build a prompt from the public signature, producer/cleanup/refusal, relevant type snippets, real test/example usage, the previous candidate and the exact failure. The prompt is capped below 8 KB.
3. Extract one fenced C block.
4. Reject unsafe C before compilation: `main()`, `system`, `popen`, `exec*`, `fork`, `vfork`, `posix_spawn`, sockets, `unlink`, `remove`, `chmod`, `chown`, `setuid`, `setgid`, `dlopen`, `__asm__`, `asm(`.
5. Compile and run the five oracles.
6. Accept only a fully verified harness. After the iteration budget, write the last candidate to `<out>.rejected.c` and exit non-zero.

The offline mock-server test runs three iterations: broken syntax, compiling no-op, then a valid branch-sensitive harness.

## `diff-fuzz`

`redzone diff-fuzz` composes ingest, build, surface, synthesis, verification, campaign, minimization and SARIF rendering. Target selection is public-entry-only and requires either a direct Git-diff boost or a transitive caller reason. The duration is split evenly across verified targets. If no public entry point reaches the diff, the command exits 0 with a notice and does not fuzz unrelated code.

## Views and determinism

`Snapshot` carries campaign metadata, stats, coverage, keyed groups, unkeyed crashes, totals, notices and optional hardening. The TUI and dashboard render `Snapshot` directly. `differential.rs` builds one database and asserts that the CLI, TUI and dashboard report identical severity counts, group counts and unkeyed counts.
