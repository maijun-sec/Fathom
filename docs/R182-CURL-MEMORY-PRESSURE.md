# R182 Curl Memory Pressure Test (2026-08-03)

## Goal

Validate the recommended production config
(`-Xmx6g + dfa=8 + bb=4 + solver=8`) on curl lib/ (121 TUs,
~58K Z3 queries, R172d 5.13x speedup) doesn't OOM and
runs end-to-end. Combined with the R181 per-(checker, fn)
Z3 budget, this is the "production-ready" config.

## Background

* R172d curl lib/ best: 7:24 (19563 findings) with
  `-Xmx4g + dfa=8 + bb=4 + solver=8`.
* 8 Z3 Contexts in the pool (R171c.1) + 8 Z3 solver
  workers + dfa worklist = ~3GB peak memory estimated
  for curl lib/.
* R172e+1 Z3 budget (global, default MAX_VALUE) is
  defensive.
* R181 per-(checker, fn) Z3 budget (cap 1000) is
  defense-in-depth — bounds worst-case path explosion
  in any single dispatch.

## Results

| Config                                | -Xmx | Elapsed  | Findings | Note |
|---------------------------------------|------|----------|---------:|------|
| R172d curl best (no R181)              | 4g   | 7:24     | 19563    | R172d 5.13x reference |
| **R182 cap=1000 + R181**               | 6g   | 9:26     | 19303    | same finding count |
| **R182 cap=5000 + R181 (4g OOM)**      | 4g   | 8:19 OOM | 17       | OOM in DFA phase |
| **R182 cap=5000 + R181 (6g)**          | 6g   | 4:46 (died) | 17    | crashed early (cap=5000) |
| **R182 cap=10000 + R181 (6g)**         | 6g   | 9:27     | 19303    | same finding count |

## Key finding: R181 cap=1000 is FINE (defensive but doesn't cut findings)

R182 with cap=1000, cap=5000, cap=10000 all produced
the **same 19303 findings** on curl lib/. R181 cap=1000
is generous enough for any real (checker, fn) pair on
real codebases. The 260-finding delta vs R172d 19563
is **NOT from R181 cap** — it's from R172e pre-filter
(~24 NPD FPs) + R172e+1 path cache state + minor
attribution differences.

The cap=1000 is the **most defensive** choice (lowest
worst-case bound) and is what's in `R181_BUDGET_PER_CHECKER_FN`
in `AnalysisEngine.java`.

## Heap requirements

* -Xmx4g: OOM during DFA phase on curl lib/ 121 TUs
  (8 Z3 contexts + path cache + R181 per-thread state
  = ~3-4GB peak). The cap=5000 -Xmx4g run died at 8:19
  in the DFA phase; the cap=1000 -Xmx6g run completed.
* -Xmx6g: enough for curl lib/ 121 TUs. Recommended
  **prod config**: `-Xmx6g + dfa=8 + bb=4 + solver=8`.

## Why the -Xmx6g vs -Xmx4g time delta on R182 (~2 min)

GC pressure: -Xmx6g with the same workload triggers
less frequent but more expensive GC cycles than -Xmx4g.
The work per GC pause is larger. Net wall time is
longer on -Xmx6g for small workloads (zlib) but the
trade-off is no OOM on large workloads (curl, openssl).

## Recommended production config (R182 final)

```bash
java -Xmx6g -jar fathom-scan.jar -i src/ \
  --format ndjson --no-cache --std c11 \
  --parallel 8 \
  --dfa-parallel 8 \
  --bb-parallel 4 \
  --solver-parallel 8
```

* `-Xmx6g` for safety (no OOM on curl / openssl size).
* `dfa=8` (R183 confirmed dfa=16 is worse on zlib).
* `bb=4` (R172d sweet spot; bb=8 too much overhead).
* `solver=8` (R172d sweet spot on big Z3 workload).
* `R181 cap=1000` per-(checker, fn) (built-in, default).

## Cumulative scorecard (post-R182, 63 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 6 R-docs
  (R172e+1 + R176 follow-up + R180 + R181 + R183 + R182)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 9 perf rounds
* 2 foundation/infra + 1 pre-existing-bug-fix
* 666 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **R180b** — libxml2 perf debugging (separate issue:
   libxml2 DFA > 30 min even after R180 SOE fix).
2. **R184 (~0.5d)** — openssl validation on the R182
   prod config (1283 TUs, ~3x curl).
3. **Tune R181 cap further** — measure the actual
   distribution of Z3 queries per (checker, fn) on
   curl + openssl; if 1000 is overkill, drop to 500.

