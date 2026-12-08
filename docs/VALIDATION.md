# Validation

This page records factual campaign notes for real open-source targets. It makes no vulnerability claim beyond what the evidence supports.

## c-ares 1.12.0 — CVE-2016-5180 control

- Commit: `51fbb479f7948fca2ace3ff34a15ff27e796afdd`.
- Fixed control: c-ares 1.13.0 (`3be1924221e1326df520f8498d704a5c4c8d0cce`), fix `65c71be1cbe587f290432bef2f669ee6cb8ac137`.
- Build: Autotools; `libcares.a` from both ASAN and cmplog passes.
- Surface: 171 entries, `trusted=true`, `ares_create_query` selected.
- Harness: automatic, all five oracles passed.
- Campaign: 111.6M executions, 128 edges, 35 harvested crash files, one keyed group.
- Group: `heap-buffer-overflow-write` in `ares_create_query.c:196`, stack hash prefix `c538f5b5db0e`.
- Minimization: 10 → 7 bytes, verified same stack hash.
- Advisory: `REDZONE-C538F5B5DB0E`, disclosable draft, CWE-787, versions unknown.
- Bundle: 5 files, `minimized=true`, 7-byte `poc.bin`; reproducer exits 134 with ASAN.
- Fixed control: the same 2-byte PoC (`5c 2e`, `\.`) exits 0 on 1.13.0.
- Autopsy: PIE/NX/FORTIFY enabled, canary disabled, partial RELRO, CET disabled; heap geometry 0 bytes after a 26-byte chunk; influence 10 probes (2 crash-dependent, 8 inert); control not proven; LAB-ONLY unpoison reached `no_second_crash` and remains **NOT DISCLOSABLE**.

Evidence assets: [c-ares influence](assets/c-ares-influence.svg) and [c-ares heap](assets/c-ares-heap.svg).

## libxml2 — current tree

- Commit: `21c8223ac091b81d5914c52eb20b1b063e29cb92`.
- Build: CMake; `libxml2.a` from ASAN and cmplog passes.
- Surface: 3,140 entries, `trusted=true`, `xmlReadMemory` selected after the public-header include fix.
- Harness: automatic, all oracles passed; 6,554 ASAN edges, 11,475 cmplog edges; corpus reduced 80 → 53.
- Campaign: 232.6M executions, 18,339 edges, 0 crashes after a 90-minute plateau.
- Result: the automatic path worked end to end; no crash was found.

## libtiff — current tree

- Commit: `d3cb3601a3a3420468d59b43630ec235b29192f8`.
- Build: CMake library build; ASAN archive produced.
- Surface: 1,439 entries, `trusted=true`; `TIFFClientOpen` correctly refused with `CallbackSignatureUnsupported`.
- Harness: expected refusal plus a manually reviewed memory-backed harness; all oracles passed; 5,038 maximum edges; corpus 49 → 29.
- Campaigns: 92.8M executions before a host reboot, then 87.2M in a resumed campaign; 57 crashes in 4 groups, 0 unkeyed.
- Findings: all four groups are ASAN allocation-exhaustion / OOM conditions (multi-gigabyte allocation requests from corrupt metadata); severity `not-exploitable`; no memory-corruption group found.
- Hangs: 81 before reboot, 42 in the resumed campaign.
- Minimization: four reproducers minimized; Markdown/OSV/SARIF reports, bundles and dossiers written.

## Fuzzing101 exercises

The pipeline was exercised on Xpdf, libexpat, libtiff, libxml2 and libsndfile in an isolated lab. The work validated the build/surface/harness/fuzz/report path against known-vulnerable versions. No novel exploitable memory corruption is claimed from these exercises.

## Benchmark guard

Magma canaries (`magma_log`, `__magma_*`) were tested as a negative control. Findings are marked **NOT DISCLOSABLE** and omitted from SARIF results, with a tool execution notification. Magma is for measuring discovery, not for filing advisories.

## What the numbers mean

- `verify passed=true`: the harness passed all five runtime oracles.
- `crashes=0`: the campaign ran correctly and found no crash.
- `groups=1`: one keyed memory-corruption group was found.
- `not-exploitable`: the crash class has no demonstrated memory-corruption primitive; allocation exhaustion is a DoS condition.
- `NOT DISCLOSABLE`: a benchmark canary was detected; do not file the finding.

No libxml2, libtiff or Fuzzing101 vulnerability is claimed by these notes.
