# Measurements for 0.3.0rc1

## Decision

Offer compact checkout to structured clients. With a small repeated task and 300 revisions, its canonical JSON measured **794 bytes**, compared with **106,386 bytes** for the full candidate response. Checkout still verified ancestry and the current secret. Full output intentionally carries the lineage and a second representation in a synthesized prompt. This size difference depends heavily on history length and artifact size. It does not measure billed tokens, successful reasoning, time saved by a developer or performance against another product.

## Local measurements

Measured 2026-12-23 on Apple M1 arm64, macOS 15.7.5, CPython 3.12.16 and SQLite 3.54.1. Same local disk, Python environment and workload, default detectors and policy, fresh temporary homes, one process, no provider or network latency. Baseline is Git `16ba671`, which reports 0.2.0 but includes post-tag changes. Raw runs include [baseline samples](evidence/base-benchmark.json) and [candidate samples](evidence/candidate-benchmark.json). All times are milliseconds, median / nearest-rank p95.

| Operation | n | Baseline | Candidate |
| --- | ---: | ---: | ---: |
| Sequential commit | 50 | 1.115 / 1.423 | 1.167 / 1.263 |
| Four threads appending to one branch | 40 | 0.609 / 23.213 | 0.776 / 28.127 |
| Full checkout after 51 commits | 20 | 5.960 / 6.151 | 5.208 / 5.295 |
| Full checkout after 300 commits | 20 | 30.634 / 31.098 | 26.899 / 27.632 |
| Compact checkout after 300 commits | 20 | Unavailable | 12.220 / 12.526 |
| Verify 300 commits | 10 | 11.598 / 12.850 | 12.869 / 12.925 |
| Verified backup | 10 | 14.131 / 15.463 | 16.483 / 19.199 |
| Verified restore | 10 | 14.037 / 14.264 | 16.432 / 17.105 |
| Redact 262,656 bytes | 10 | 65.159 / 67.071 | 76.270 / 78.462 |
| Restore 272,128 masked bytes | 10 | 1.390 / 1.539 | 1.454 / 1.832 |

One initial write warms the connection path. Each short checkpoint carries one decision, one small source snippet with the same email, and one next action. Timing includes connection management and commit. Thread latency excludes time waiting for a worker slot. Size uses canonical engine JSON before CLI or transport wrapping. Main database files grew from 40,960 to 188,416 bytes between commits 1 and 300 on both runs. This excludes live WAL sidecars. No extrapolation to large binary artifacts or high-cardinality secrets is appropriate.

Each large input contains 256 occurrences of one email. At median time redaction moved about 3.84 versus 3.28 MiB/s and rehydration 186.7 versus 178.5 MiB/s, baseline then candidate. Repeated values favor the restoration cache. Broader detection and reference checks cost time. An intermediate implementation took 20.094 ms median to verify 300 revisions because it decrypted the same record repeatedly. Within a single read snapshot the candidate now authenticates each row once and checks every reference for membership. This invariant has a regression test.

Total process CPU seconds were 2.226 versus 2.618. Peak process RSS was 33.42 versus 41.69 MiB. The candidate process ran extra compact reads. These are whole-run observations including Python and imported libraries, not per-operation costs. Tail measurements with ten samples are the observed maximum. This small, sequential comparison has no randomized run order, cache control, power-loss simulation or confidence intervals. The separate [detector analysis](DETECTION.md) includes misses and false alarms. No production service-level objective follows.

## Reproduce

Run from the full Git checkout with pinned development dependencies installed. No live credentials are needed. Output varies with timing and timestamp precision. Retain the original evidence and write any new run to another directory.

```sh
set -eu
work="$(mktemp -d)"
git archive 16ba671 relayvault | tar -xf - -C "$work"
PYTHONPATH="$work" python scripts/benchmark.py > "$work/base.json"
PYTHONPATH="$PWD" python scripts/benchmark.py > "$work/candidate.json"
PYTHONPATH="$work" python scripts/detection_eval.py > "$work/base-detection.json"
PYTHONPATH="$PWD" python scripts/detection_eval.py > "$work/candidate-detection.json"
echo "$work"
```

For adoption evidence, compare with Markdown plus operator recovery using the [paired protocol](VALIDATION.md). Before a scale claim, independently repeat on multiple storage devices, at least 10,000 mixed revisions, many unique credentials, reader and writer processes, constrained memory, high-percentile payloads and blocked writes. Measure timeouts, fairness, checkpoint contention and disk amplification with WAL retained.
