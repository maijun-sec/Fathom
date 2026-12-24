# R458 (2026-08-11) — Path-sensitive BFS — HYPOTHESIS FAILED, REVERTED

**Cycle**: 18 (R458)
**Status**: REVERTED — 0 metric effect; R457 step 1+2 remains the
shipped state. R457 -100 TP / -346 FP trade is the cycle 17
final state.

## Background

R457 step 1+2 shipped with -100 TP / -346 FP / +2.2pp P / -1.9pp R
on CWE-190 + CWE-191 combined. R457 doc identified R458 as the
follow-up to recover the -79 TP regression in CWE-190 by tracking
the switch scrutinee const to know which case body is live
(R457 doc "Future work" section).

## R458 design (HYPOTHESIS)

When the R441 cross-block BFS walks a block whose terminator is
a `Switch` or `Branch` with a const condition, identify the
live case / arm and mark the dead labels so the BFS doesn't
visit them. The CWE-190 fscanf 15/31 BAD case has
`switch(6) { case 6: fscanf; }` — condition is TacConst 6, so
case 6 is live and the default arm is dead. The GOOD G2B2 case
has the same structure but with `data = 2` in case 6 — the BAD
case's fscanf is in the live arm, the GOOD case's `data = 2`
is also in the live arm. The dead default arm's
`printLine("Benign, fixed string")` should be skipped.

## Implementation (R458, REVERTED)

Two changes in `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`:

1. **R441 BFS worklist init** — add a `deadLabels` set; check
   when pushing boBlock's predecessors.

2. **R441 BFS reverse walk** — when the loop sees a `Switch`
   or `Branch` terminator, look up the const value of the
   condition (via `resolveConstFromR91Propagated`); mark the
   non-live case labels (for Switch) or the dead arm (for
   Branch) in `deadLabels`.

3. **R441 BFS predecessor walk** — skip labels in
   `deadLabels` when pushing; also re-check the worklist
   head and pop dead labels that were already queued.

## Result (R458)

R458 had **0 metric effect** on the CWE-190 / CWE-191 corpus:

| Metric   | R457 step 1+2 | **R458** | Δ |
|----------|--------------:|---------:|--:|
| CWE-190 TP | 5327        | 5327     | 0 |
| CWE-190 FP | 2687        | 2687     | 0 |
| CWE-190 P  | 72.8%       | 72.8%    | 0 |
| CWE-190 R  | 91.9%       | 91.9%    | 0 |
| CWE-191 TP | 3957        | 3957     | 0 |
| CWE-191 FP | 1310        | 1310     | 0 |
| CWE-191 P  | 80.6%       | 80.6%    | 0 |
| CWE-191 R  | 91.5%       | 91.5%    | 0 |

`R457Cwe190FscanfAddrOfKillTest` (2/2 PASS) and
`R454Fscanf1531FireCheckTest` (1/1 PASS) both pass with R458
ON or OFF.

## Why R458 had 0 effect

R457 step 2's `isTaintedByCall` filter already correctly
handles the CWE-190 fscanf 15/31 GOOD case:

- `printLine("Benign, fixed string")` has no `&`-arg → filter
  says "not writer" → BFS continues → finds `data = 2` def →
  returns true → `operandsConstAndSafe` runs → const-fold
  succeeds → suppress.

The CWE-190 fscanf 15/31 BAD case:

- `fscanf(stdin, "%d", "&data")` has `&data` TacConst arg →
  filter says "writer" → BFS returns false → Z3 path → TP.

R458's dead-label logic was a layer on top of R457 step 2's
filter, but the filter alone already eliminates the over-fire.
The dead-label logic doesn't change behavior because the BFS
already correctly identifies taint writers and continues past
non-writers.

## Where the -79 TP regression actually comes from

The 79 TP lost in CWE-190 is in sub-cases where the R441 BFS
visits a `Call` that:
- Is NOT a `&<opName>` writer (filter says "not writer")
- BUT the `Call`'s return value or some other side effect
  invalidates the const-fold's `data` constancy in a way the
  R91-1 propagator doesn't capture

Examples (hypothesised, not verified):
- `fgets(buf, n, stdin)` followed by `data = atoi(buf)`. The
  fgets Call has no `&data` arg, but it writes to `buf`. R91-1
  marks `data_1 = UNKNOWN` (from atoi Call), but if R91-1's
  const-fold for some other operand in the same binop is
  stale, the const-fold fails differently.
- `recv(s, buf, n, 0)` patterns where `s` is a socket and
  `data` is in a different stack frame.

The proper fix is **path-sensitive taint in R91-1 itself**
(track which `Call`s can write to which vars on which paths),
which is a much larger refactor than R458.

## Files reverted

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — R458 changes removed (~50 lines reverted); R457 step 1+2
  state preserved.

## Future work

- **R459 (cycle 19+)**: path-sensitive R91-1 taint. Mark
  `data_1` as UNKNOWN only on the path where a
  `Call(&data)` is reached. Would let the R457 step 1+2
  const-fold work for sub-cases where R91-1 currently
  over-trusts an initial-value const.
- **CWE-606 Unchecked Loop** (1-2d, +200 TP): new checker
  for the CWE-606 family (200+ BAD sub-cases currently
  undetected). Independent recall gain.
- **R335 source-to-sink path** (4.5d, design done): tier 1
  source always-on + tier 2 full path opt-in. All CWE
  families benefit.

## Cross-project lessons

1. **Two-step fixes can have unintended cascading effects.**
   R457 step 2's filter (the "no-arg = not writer" rule) was
   supposed to be the over-fire fix. R458's path-sensitive
   BFS was supposed to be the recovery for R457 step 2's
   lost TP. But the filter alone already handles the
   over-fire case correctly, so R458 is a no-op. When a
   filter-based fix is working, the structural alternative
   is redundant.
2. **Hypothesis-driven design needs measurement to validate.**
   R457 doc's "Future work" section projected R458 would
   recover -79 TP. The measurement shows R458 has 0 effect.
   The projection was wrong because the analysis conflated
   "R441 BFS visits a Call" (the over-fire mechanism) with
   "R441 BFS visits a dead arm" (a different over-fire
   mechanism). R457 step 2's filter fixes the former; R458
   addresses the latter but the latter was already
   incidentally fixed.
3. **R91-1 path-insensitivity remains the real bottleneck.**
   The -79 TP regression is from R91-1's stale
   `data_1 = some initial const` for sub-cases where the
   actual write happens via a path R91-1 doesn't track. The
   proper fix is path-sensitive R91-1 (R459), not BFS path
   sensitivity (R458).
