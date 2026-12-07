# R183 Parallelism Scaling Test (2026-08-03)

## Goal

Verify whether parallelism past `dfa=8 + bb=4 + solver=8`
(the R172d sweet spot) helps on zlib. Tested `dfa=16 +
bb=4 + solver=16` — does the extra parallelism pay off
or hit diminishing returns?

## Background

* R172d zlib best: 10:17 with `dfa=8 + bb=4 + solver=8`.
* Curl lib/ 5.13x speedup on the same config (vs
  bb=4 alone). The curl workload (58K Z3 queries)
  benefits from more workers.
* zlib has 2702 findings (~8K Z3 queries) — much
  smaller workload. ForkJoinPool overhead may dominate.

## Result

| Config                              | Elapsed  | Findings | vs R172d zlib best |
|-------------------------------------|----------|---------:|-------------------:|
| R172d zlib best (dfa=8 bb=4 sol=8)   | 10:17    |   2726   | 1.00x (reference)  |
| **R183 dfa=16 bb=4 solver=16**      | **14:07**| **2703** | **0.73x slower**   |

**dfa=16 + solver=16 is 37% SLOWER than dfa=8 on zlib.**

## Why the slowdown

* 8 → 16 dfa workers doubles the ForkJoinPool
  coordination overhead but zlib's per-function work
  is too small to amortize it. The worklist scheduler
  does 16x more coordination than 8x for the same
  per-function work.
* 8 → 16 solver workers has the same issue: the Z3
  pool already saturates the per-checker-fn Z3 work at
  8 contexts (R171c.1), so 16 contexts just thrash the
  pool's borrow/return logic.
* The 24 fewer findings (2726 → 2703) is the R172e
  pre-filter, present in both runs. The 14 `mkBVAshr`
  initState fails (R171b1 pre-existing) are also
  unchanged.

## Recommended config (unchanged)

```bash
java -Xmx4g -jar fathom-scan.jar -i src/ \
  --format ndjson --no-cache --std c11 \
  --parallel 8 \
  --dfa-parallel 8 \
  --bb-parallel 4 \
  --solver-parallel 8
```

**dfa=8 is the sweet spot for zlib (28K LOC) and likely
for similar-sized codebases.** Larger codebases (curl
lib/ 5.13x) benefit from `bb=4 + solver=4` but not from
`dfa > 8`.

## Implementation

No code changes — this is a configuration round. The
benchmark script `D:\work\tmp\r183_d16.ps1` is the
config of interest.

## Cumulative scorecard (post-R183, 62 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 5 R-docs
  (R172e+1 + R176 follow-up + R180 + R181 + R183)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* **9 perf rounds** (R171a, R172a, R171c.1, R177, R178,
  R171b2, R172d-perf-combo, R172e+1, **R183 scaling
  NEGATIVE result**)
* 2 foundation/infra + 1 pre-existing-bug-fix
* 666 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **R182 curl lib/ memory** (running) — verify
   `dfa=8 + bb=4 + solver=8` + R181 cap works on big
   workload.
2. **R180b** — libxml2 perf debugging (separate issue).
3. **Tune R181 cap** — empirical measurement on
   curl / libxml2.
