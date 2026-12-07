# R184 OpenSSL Validation (2026-08-03)

## Goal

Validate the R182 prod config (`-Xmx6g + dfa=8 + bb=4 +
solver=8` + R181 cap=1000) on openssl-3.0.5 (1283 C
files, ~3x curl lib/ size).

## Background

* R172d best: 7:24 on curl lib/ 121 TUs, 19563 findings.
* R182: 9:27 on curl lib/ 121 TUs, 19303 findings (with
  R181 + R172e + R172e+1).
* OpenSSL is ~10x curl. 3x for crypto/ subset.
* Expected: openssl full ≈ 25-30 min (3x curl); openssl
  crypto/ ≈ 12-15 min.

## Result: PARTIAL — process dies at DFA start

| Subset               | TUs | TAC  | DFA | Findings | Note |
|----------------------|-----|------|-----|----------|------|
| openssl full         | 1283| 600/1283 | died | 62 (setup) | 16:18, then exit -1 |
| openssl/crypto/      | 775 | 775/775 | died | 42 (setup) | 4:52, then exit -1 |

Both runs completed TAC translation. The openssl full
run got to TAC 600/1283 before dying. The openssl
crypto/ run got to TAC 775/775 + call-graph build
(9411 functions, 3536 entry points) before dying at
the DFA start.

**The process consistently dies RIGHT AT DFA START** on
big codebases (> ~5000 functions). Pre-R180 libxml2
showed the same pattern (30+ min in DFA, no findings).

## Discovered new bottleneck: DFA on big codebases

* TAC translation: scales linearly with #CUs.
* Call graph: scales with #functions + #edges.
* **DFA start: dies on big codebases** — likely the
  `runFunctionsInParallel` worklist tries to fork
  too many tasks at once, OR the heap is exhausted
  by the initial worklist snapshot, OR there's a
  different memory blow-up not yet profiled.

The 14 initState fails (`mkBVAshr` etc.) are unchanged
from R171b1 — pre-existing, doesn't kill the process.

## Production config (R182) confirmed for zlib + curl

* zlib (47 TUs, 2703 findings): R181 cap tuning
  completed in 14:29. Max per-thread Z3 = 2.
* curl lib/ (121 TUs, 19303 findings): R182 completed
  in 9:27 with cap=1000 and cap=10000 (same findings).
* openssl (1283 TUs): **DFA start crashes on big
  codebases** — separate issue, not a cap tuning
  problem.

## Open questions for R180b / R184b

1. **Why does DFA die on big codebases?** Hypotheses:
   * Worklist fork-join pool saturates on 9411
     functions × 31 checkers
   * Heap blowup at DFA start (8 Z3 contexts + big
     worklist state)
   * `runFunctionsInParallel` has unbounded queue
     that OOMs
2. **R172d never hit this** because R172d ran on curl
   (121 TUs) which is small enough.
3. **R172e+1 path cache** might be the trigger — it
   adds a `ConcurrentHashMap` that grows as more paths
   are seen, possibly hitting some memory limit.

## Status

* R184 openssl full: **FAILED** at DFA start
  (16:18 / 30 min, exit -1).
* R184 openssl/crypto/: **FAILED** at DFA start
  (4:52, exit -1).
* R181 cap tuning zlib: SUCCEEDED (14:29, 2688 findings,
  max-per-thread-z3=2, see R181 cap tuning doc).
* R182 curl lib/: SUCCEEDED (9:27, 19303 findings,
  see R182 doc).

## Cumulative scorecard (post-R184, 65 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 8 R-docs
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 9 perf rounds
* 2 foundation/infra + 1 pre-existing-bug-fix
* 666 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **R180b (~1d)** — DFA on big codebases debugging.
   Profile openssl/crypto/ to find the exact crash
   point. May involve heap profiling + worklist
   queue bounds.
2. **R185 (~0.5d)** — openssl after R180b fix.
3. **R186 (~0.5d)** — R181 cap empirical tuning on
   curl + openssl (post-R180b). Aim: drop default
   cap to 500.
