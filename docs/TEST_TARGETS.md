# Test Targets

This page lists source trees that exercise REDZONE end to end. Use an isolated VM or container for intentionally vulnerable versions. Only test systems you own or are authorized to assess.

## Recommended first targets

| Target | Repository | Build system | Why it is useful |
| --- | --- | --- | --- |
| cJSON | <https://github.com/DaveGamble/cJSON> | CMake | Small real C parser with direct-buffer entry points; fast first campaign. |
| libpng | <https://github.com/pnggroup/libpng> | CMake | Real image parser with a public header and a ready-made `contrib/pngsuite` corpus. |
| libtiff | <https://gitlab.com/libtiff/libtiff> | CMake | Callback/handle API that exercises refusal handling and manual harness review. |
| libxml2 | <https://gitlab.gnome.org/GNOME/libxml2> | CMake | Large parser with `xmlReadMemory`-style direct entry points. |
| libcoap | <https://github.com/obgm/libcoap> | CMake/Autotools | CoAP/IoT packet parsing; useful callback and handle shapes. |
| mosquitto | <https://github.com/eclipse/mosquitto> | CMake | MQTT packet paths with a real network-facing parser. |
| mbedTLS | <https://github.com/Mbed-TLS/mbedtls> | CMake | Certificate and handshake parsers; DER/PEM seeds. |
| openjpeg | <https://github.com/uclouvain/openjpeg> | CMake | JPEG 2000 stream and header parsing. |

## Example: cJSON

```sh
git clone --depth 1 https://github.com/DaveGamble/cJSON.git "$TMP/cjson"
redzone build "$TMP/cjson" --work "$TMP/cjson-work"
redzone surface "$TMP/cjson" \
  --header "$TMP/cjson/cJSON.h" \
  --manifest "$TMP/cjson-work/build/build_manifest.json" \
  --top 10
redzone harness "$TMP/cjson" \
  --header "$TMP/cjson/cJSON.h" \
  --manifest "$TMP/cjson-work/build/build_manifest.json" \
  --entry cJSON_ParseWithLength \
  --out "$TMP/cjson-harness.c"
redzone verify "$TMP/cjson-harness.c" \
  --seeds "$TMP/cjson-seeds" \
  --manifest "$TMP/cjson-work/build/build_manifest.json"
```

A 20-second campaign with two instances should run well over a million executions on a small parser. A `crashes=0` result means the pipeline worked and found no crash.

## Example: libpng

```sh
git clone --depth 1 https://github.com/pnggroup/libpng.git "$TMP/libpng"
mkdir -p "$TMP/libpng-seeds"
cp "$TMP/libpng"/contrib/pngsuite/*.png "$TMP/libpng-seeds/"
redzone build "$TMP/libpng" --work "$TMP/libpng-work" --target png_static
redzone surface "$TMP/libpng" \
  --header "$TMP/libpng/png.h" \
  --manifest "$TMP/libpng-work/build/build_manifest.json" \
  --top 15
```

Callback-style entry points such as `png_set_read_fn` need a reviewed harness or the agentic loop; do not force a direct-buffer shape.

## Isolated-lab targets

These are intentionally vulnerable or benchmark projects. Run them only in a lab.

| Project | Purpose | Note |
| --- | --- | --- |
| [Fuzzing101](https://github.com/antonio-morales/Fuzzing101) | Known-vulnerable Xpdf, libexpat, libtiff, libxml2, libsndfile exercises. | Expect per-exercise build and harness adjustments. |
| [Magma](https://github.com/HexHive/magma) | Ground-truth benchmark with real projects. | REDZONE detects Magma canaries and marks findings **NOT DISCLOSABLE**. |
| [Fuzzer Test Suite](https://github.com/google/fuzzer-test-suite) | Known crashing inputs and build scripts. | Useful for rediscovery comparisons. |

## Target checklist

- [ ] The source builds locally.
- [ ] CMake/Autotools/Meson/Make is detected or `--compile-commands` is supplied.
- [ ] `build_manifest.json` exists.
- [ ] A public header is identified.
- [ ] At least one synthesizable entry point is found.
- [ ] Three or more valid seeds exist for the divergence oracle.
- [ ] `redzone verify` reports `passed=true` with all five oracles.
- [ ] Dependencies are linked with `--library`, `--library-dir` and `--flag`.
- [ ] A short campaign runs before a longer one.
- [ ] Findings remain in the lab; no unauthorized testing.

## Interpreting results

| Result | Meaning |
| --- | --- |
| `verify passed=true` | The harness passed execution, stderr, divergence, novelty and stability. |
| `crashes=0` | The campaign ran correctly and found no crash. |
| `groups=1` | One keyed memory-corruption group was found. |
| `not-exploitable` | No demonstrated memory-corruption primitive; allocation exhaustion is a DoS condition. |
| `NOT DISCLOSABLE` | A benchmark canary was detected; do not file the finding. |

Do not treat a missing crash as evidence of absence; do not treat a crash as a vulnerability without a reproducible, in-scope impact analysis.
