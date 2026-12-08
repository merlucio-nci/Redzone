# AFL++ probe fixtures

These are real captures from AFL++ 4.21c on this machine, produced with a tiny ASAN target built by
`afl-clang-fast`:

```sh
afl-clang-fast -g -O1 -fno-omit-frame-pointer -fsanitize=address target.c -o target
AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  afl-fuzz -i seeds -o findings -m none -V 5 -M main -p fast -- ./target
```

- `fuzzer_stats.txt` is the real `findings/main/fuzzer_stats`.
- `plot_data.txt` is the real `findings/main/plot_data`.

Addresses, PIDs, timings, and execution rates in the captures are volatile. The parser tests assert
the structural fields, the sum-vs-max aggregation rule, and the coverage-drop detection rather than
the volatile values.
