# Seven-day alert report

The normal-window CLI consumed 57.4% less peak memory and processed 38.3% more records per second. This measures offline annotation accounting. Source coverage, detection accuracy and alert delivery time require separate evidence.

| Revision | CLI P50 / P95 / P99 / P99.9, s | Median wall ± sample SD, s | Records/s¹ | Mean CPU s | Median peak RSS, KiB |
|---|---|---|---:|---:|---:|
| `de3b1da0a8179e8d2bdf394b40c9e0f9e41c6ce3` | 4.021 / 4.205 / 4.205 / 4.205 | 4.074 ± 0.370 | 74,306 | 3.909 | 344,980 |
| `41fa4ae20dddd7669e92dbd71126bcba1d5815c4` | 2.814 / 3.749 / 3.749 / 3.749 | 2.946 ± 0.477 | 102,772 | 3.130 | 146,834 |

¹ Input rows divided by median wall time. Six alternating AB/BA pairs with fresh CLI processes, separate warmup, profile and cooldown. All six paired wall times improved (two-sided sign test p = 0.03125). Median wall fell 27.7%. Each sample is one complete report including child startup. With only six reports per arm, nearest-rank P95 through P99.9 all equal the maximum and give limited information about extreme tails. [Samples and hashes](docs/evidence/normal-window.json) and [cProfile output](docs/evidence/normal-window.profile.txt) include both revisions.

## Cost and change

On the original CLI, JSONL loading took 3.176 s and validation plus event indexing took 4.215 s, separate calls accounting for 97.4% of 7.586 profiled seconds. The list and a copied event dictionary overlapped in memory. The new reader decodes each row using one strict decoder per file. The normal window keeps only the three values needed to reject conflicting duplicates per unique ID. It counts the first occurrence and still checks every subsequent row, including its original timestamp spelling. Both reporting CLIs close the stream on early failure.

The trade-off is O(unique IDs) storage for exact duplicate detection. Validation, including the nested stream reader, still took 7.334 of 7.881 instrumented seconds. Profiling adds per-yield overhead. The timing table excludes instrumentation. For inputs with multiple defects the first reported error can change as validation now runs during reading.

## Reproduction

From a full checkout on Linux with Python 3.14.4, select an available core (here an Intel Core i9-13900K E-core, logical CPU 30, 129,211,160 KiB RAM, Ubuntu 26.04.1, 7.0.0-48-generic, GCC 15.2.0 Python build). Other work shared the host. Warm filesystem cache.

```sh
taskset -c 30 python3 -I -B scripts/bench-window.py de3b1da0a8179e8d2bdf394b40c9e0f9e41c6ce3 41fa4ae20dddd7669e92dbd71126bcba1d5815c4 > windows.json 2> windows.profile
```

The driver generates 293,549 unique alerts, 9,174 identical repeats, 32 rule IDs and three annotation classes over seven days (59,535,244 bytes). Execution and detection joins are empty to isolate normal-window reporting. It checks the independent counts and the complete output digest in every phase. `python3 -B -m unittest detect.report.test_window_stream` also checks a shuffled 10,000-ID differential fixture, mutable rows, duplicate conflicts, late malformed records, time boundaries and input limits. `make test` runs the repository suite.

## Regression checks

Run `make test-python` on a configured checkout for the Python suite, including the streaming window tests. To exercise the reporting code alone, run `python3 -E -s -B -m unittest detect/report/test_*.py` from the repository root.

All 57 reporting tests passed, including full-index equivalence, exact timestamp and mutable-input handling, and rejection of a late invalid record before any partial output. The offline `make test` run on the measured implementation passed with three skips before the three new reporting tests joined the default target. The report-only rerun covers all seven modules after that change. The separate image publishing workflow requires a configured protected deployment context. No publishing credentials or policy changes are needed for the benchmark.
