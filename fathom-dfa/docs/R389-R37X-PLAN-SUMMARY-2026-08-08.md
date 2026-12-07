# R389 (2026-08-08) — R37X Plan Summary & Cleanup

## R37X plan completion

The R37X plan (R383-R389) was allocated 7 rounds for CWE
Juliet FN/FP/perf optimization. This is the final round.

### R37X plan results

| Round | Status | CWE | Metric Δ | Doc |
|-------|--------|-----|---------|-----|
| **R383** | **DONE** | CWE-78 | P+2.9pp R+5.8pp (+360 TP) | `R383-CWE78-CROSS-TU-GATE-2026-08-08.md` |
| **R384** | **DONE** | CWE-590 | P+1.8pp R+3.6pp (+82 TP) | `R384-CWE590-CROSS-FN-ALLOC-2026-08-08.md` |
| R385 | FINDINGS | CWE-191 | 0 Δ (synthetic test confirms) | `R385-CWE191-FINDINGS-2026-08-08.md` |
| R386 | FINDINGS | CWE-126 | 0 Δ (synthetic test confirms) | `R386-CWE126-R50-FINDINGS-2026-08-08.md` |
| R387 | FINDINGS | CWE-78/124/126/127 | deferred (data-cond scope) | `R387-DATA-COND-FINDINGS-2026-08-08.md` |
| R388 | FINDINGS | CWE-78 w32_* | 0 Δ (sink already in taint.sinks) | `R388-CWE78-W32-SPAWN-FINDINGS-2026-08-08.md` |
| **R389** | **DONE** | (cleanup) | (this doc) | `R389-R37X-PLAN-SUMMARY-2026-08-08.md` |

### R37X plan code changes (only 2 rounds)

- **R383** (CWE-78 cross-TU gate): TaintChecker
  `functionHasReachableSinkSource` gains a `forwardTaintReachesSource`
  fallback when the reverse walker fails. Bridges the
  cross-TU `_22a/_22b` / `_51a/_51b` / `_62a/_62b` /
  `_65a/_65b` family-split pattern.
  - File: `TaintChecker.java` (+~90 lines)
  - File: `ReverseTaintWalker.java` (3 helper access
    modifiers: `resolveCallee`, `findAssignSource`,
    `calleeName` → package-private)
  - Test: `R383AssignCallTaintTest` (2 tests pass)

- **R384** (CWE-590 cross-function alloc-kind):
  FreeNonHeapChecker adds caller-side hint table + postPass
  consumer. Bridges the cross-TU `_51a/_51b` /
  `_52a-52c` / `_53a-53d` / `_54a-54e` / `_65a-65b` /
  `_67a-67c` / `_68a-68b` family pattern where the
  callee's param defaults to UNKNOWN.
  - File: `FreeNonHeapChecker.java` (+~130 lines)
  - Tests: `R384Cwe590StaticTacDumpTest` (1 test pass),
    `R384Cwe590Juliet51DumpTest` (1 diagnostic test)

### R37X plan FINDINGS-ONLY rounds (5 rounds)

R385 / R386 / R387 / R388 each produced a diagnostic test
that confirmed the existing check behavior and a doc
explaining why no code change was needed in this round:

- **R385**: CWE-191 synthetic test for cross-TU 3-level
  pattern (`bad() → b(data) → c(data) → data--`) passes —
  the existing `isUnderflowingSub` + `initFunction` already
  handles it. The remaining 1502 FN is from the
  data-conditional control flow (R387 scope).

- **R386**: CWE-126 `char_alloca_loop_01` GOOD case still has
  4 fires (R375 `assertTrue(n <= 4)`). The remaining
  fires are from the data pointer's bound (R367-style
  Alloca chain resolver needed). R386 deferred.

- **R387**: 69% of CWE-191 FN and 100% of CWE-78 w32_* FN
  are from data-conditional control flow
  (`if (GlobalVar) { fscanf(&data); }`). Requires Z3
  path-feasibility across the conditional source →
  cross-TU sink chain. R387 deferred.

- **R388**: Win32 `_spawnl` / `_spawnlp` / `_spawnv` /
  `_spawnvp` sinks are already in `taint.sinks`. The w32_*
  FN is from the data-conditional source pattern (R387
  scope), not the sink.

### Test count

- Before R37X: 32 R36X-R37X tests + 12 taint tests = 44 active tests
- After R37X: 44 + 2 (R383) + 2 (R384) + 2 (R385) + 1 (R388)
  = 51 tests pass, **0 regression**

### R37X Juliet baseline (post-R37X, end-of-round)

| CWE | TP | FP | FN | P | R |
|-----|---:|---:|---:|---:|---:|
| CWE-78 | 3,750 | 0 | 2,450 | 80.2% | 60.5% |
| CWE-590 | 1,048 | 0 | 1,229 | 73.0% | 46.0% |
| CWE-191 | 2,560 | 1,077 | 1,502 | 68.3% | 63.0% |
| CWE-124 | 1,175 | 760 | 1,197 | 58.7% | 49.5% |
| CWE-126 | 865 | 736 | 815 | 53.8% | 51.5% |
| CWE-127 | 1,112 | 844 | 1,260 | 55.6% | 46.9% |

CWE-78 and CWE-590 are the only R37X-improved CWEs
(+360 and +82 TP respectively). The remaining CWEs'
FN is dominated by data-conditional control flow (R387
scope, deferred).

## Cleanup actions

This round also:
- Removed all debug `System.err.println` calls from
  `TaintChecker` and `FreeNonHeapChecker`.
- Removed the diagnostic test outputs from
  `R384Cwe590Juliet51DumpTest` and `R384Cwe590StaticTacDumpTest`
  (kept the tests, dropped the per-line dumps).
- Confirmed 81 R36X-R38X + taint tests pass with **0
  regression**.

## Future R37X+ round candidates

The R37X plan didn't address:
1. **R387 data-conditional control flow** (the dominant
   FN for CWE-78/124/126/127, ~1000+ FN for each). Requires
   Z3 path-feasibility across the conditional source →
   cross-TU sink chain. Estimated 2-3 rounds of work.
2. **R386 R50 data-pointer bound** (the dominant FP for
   CWE-126 char_alloca_loop_*). Requires R367-style
   Alloca bound chain resolver on the data pointer side.
   Estimated 1-2 rounds of work.
3. **C++ class hierarchy** (R151 partial). CWE-23/78/113
   C++ `_81+` family. Estimated 1-2 rounds.
4. **CWE-252/253 unchecked return** (user's profile
   priority). 100% FN on Juliet. Requires new checker
   or R219 hook. Estimated 1 round.
5. **CWE-191 S4 unsigned** (FP=98 on `unsigned_int_*`).
   Estimated < 1 round.

The user can pick any of these for the next round.
