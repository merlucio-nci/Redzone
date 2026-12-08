# Autopsy 2.0

`redzone-autopsy` turns a crash group into evidence. It never emits an exploit payload. The dossier is written as Markdown, JSON, SVG, GDB scripts, the PoC and the raw report.

## Binary hardening

The inspector reads the target ELF with the `object` crate and reports:

- PIE (ET_DYN + PT_INTERP);
- NX (PT_GNU_STACK without PF_X);
- stack canary (`__stack_chk_fail` / `__stack_chk_guard`);
- RELRO (PT_GNU_RELRO and immediate binding);
- FORTIFY (`__*_chk` symbols, excluding `__stack_chk*`; a user `crc_chk` does not count);
- CET IBT/SHSTK GNU property notes;
- `DT_RPATH` and `DT_RUNPATH` strings;
- whether the static symbol table is absent (`stripped`).

Every non-unknown state carries evidence.

## ASAN heap and shadow map

`parse_heap` extracts the fault address, chunk bounds, allocation size, relation (before/inside/after), allocator hint and the ASAN shadow row. `heap.svg` renders the left redzone, allocated chunk, right redzone, fault address and shadow legend.

## Differential influence heatmap

`build_influence_map_with_jobs` probes sampled bytes in parallel with `std::thread::scope` and an atomic work index:

- default jobs: `min(available_parallelism, 4)`;
- explicit jobs are clamped to 1–4;
- each worker creates its own temporary input file;
- `setarch -R` is used when available for stable fault addresses.

Roles:

| Role | Meaning |
| --- | --- |
| `address_control` | The byte moves the fault address across three or more distinct states. |
| `layout_shift` | The byte changes the fault address between two states, consistent with a heap-layout or size-bucket shift rather than direct address control. |
| `crash_dependency` | Mutating the byte removes the crash. |
| `path_divergence` | The crash persists but the stack hash changes. |
| `inert` | No observable change. |

For a same-stack mutation with a different fault address, two confirmation probes (`input[offset] ^ 0x01` and `input[offset].wrapping_add(0x10)`) distinguish three-or-more distinct fault states (`address_control`) from a two-state layout shift. The SVG uses crimson for address control and amber for layout shift.

## Control prover

The DeBruijn prover runs a native target under GDB in batch mode and searches:

- instruction pointer, fault address, stack pointer and general registers;
- stack words parsed from `x/8gx $rsp`, reported as `Stack[RSP+0x...]` with priority 3;
- ARM64 registers (`pc`, `sp`, `lr`, `x0`..`x30`) in addition to x86/x86-64.

`probe_control_guided` ranks up to three contiguous spans of `address_control`, `layout_shift` or `inert` bytes, overwrites only the span with the cyclic pattern and reports `start + relative_offset` with `method=debruijn_guided`. If no guided span matches, it falls back to the header-preserving `[0, 8, 16]` strategy.

## LAB-ONLY redzone unpoison

The lab keeps ASAN detection intact, then runs a second batch GDB session that temporarily marks the redzone shadow bytes addressable and continues. It is **analysis-only** and **NOT DISCLOSABLE**.

- A baseline replay under `setarch -R` runs before planning, so `fault_address`, `chunk_start` and `chunk_end` match the GDB session address space. The stored report is used only if replay fails.
- The ASAN shadow offset is computed from the fresh report as `shadow_row - ((app_addr & !127) >> 3)`, validated page-aligned and in the x86-64 shadow range; `0x7fff8000` is the fallback.
- The breakpoint file path is validated before `format!("{file}:{line}")`: CR, LF, NUL, semicolons, backticks, quotes, backslashes, whitespace and control characters are rejected.
- The script disables its own breakpoint (`disable $bpnum`) before `continue`.
- Post-redzone outcomes are `second_crash`, `no_second_crash`, `asan_stopped`, `skipped` or `unknown`.

## Call-graph reachability

With `--surface surface.json`, the dossier takes the top symbolized target frame's function and computes up to three shortest paths from public API entry points. The result contains `entry_point`, `path`, `depth` and `public_paths_found`, rendered as an ASCII call tree in Markdown and the console.

## Artifacts and escaping

Each group directory contains `dossier.md`, `dossier.json`, `gdb.cmd`, optional `lab-gdb.cmd`, `influence.svg`, `heap.svg`, `poc.bin` and `report.txt`. Every dynamic string interpolated into SVG is XML-escaped (`&`, `<`, `>`, `"`, `'`).
