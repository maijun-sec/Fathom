# R181 Per-(checker, fn) Z3 Query Budget (2026-08-03)

## Goal

R172e+1 added a global Z3 query counter + budget. That
bounds the *whole run* but a single pathological
(checker, function) pair can blow the global budget and
starve all the other (checker, fn) pairs. R181 adds a
finer per-(checker, fn) budget: each (checker, function)
dispatch gets a fresh 1000-query cap, so no single
pair can dominate.

## Background

* R172e+1: `Z3Solver.z3QueryCount` (AtomicInteger) +
  `z3QueryBudget` (default `Integer.MAX_VALUE`) bound
  the global Z3 query volume. `freshSolver()` returns
  `null` when the cap is hit.
* The engine dispatches per-instruction checkers in
  parallel via `dispatchCheckerHook`. Each worker runs
  one checker's `initState` / `checkState` / `exitState`
  on a single function. A pathological checker on a
  single function (e.g. one with deeply-nested Z3 queries)
  can starve all other (checker, fn) pairs.
* R181 fix: per-thread budget set by the engine at the
  start of each dispatch, reset after. Default cap = 1000
  queries per (checker, fn).

## Implementation

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/Z3Solver.java`:

1. **Per-thread state** (R181 new fields):
   * `z3QueryCountByThread: ThreadLocal<AtomicInteger>`
     — per-thread consumed count.
   * `z3QueryBudgetByThread: ThreadLocal<Integer>` —
     per-thread cap. Default `Integer.MAX_VALUE` (no cap
     until the engine sets one).

2. **API** (R181 new methods):
   * `setThreadZ3QueryBudget(int)` — set the current
     thread's cap; return the previous value (for
     save/restore).
   * `getThreadZ3QueryBudget()` — read the current
     thread's cap.
   * `getThreadZ3QueryCount()` — read the current
     thread's consumed count.
   * `resetThreadZ3QueryCount()` — reset the current
     thread's counter to 0 (call at the start of each
     (checker, fn) dispatch).

3. **`tryConsumeZ3Query()`** — now checks the per-thread
   budget FIRST (more restrictive when set), then the
   global budget. Both counters are incremented on
   success. `freshSolver()` rolls back both on failure.

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`:

* `dispatchCheckerHook` saves the current per-thread
  budget, sets it to `R181_BUDGET_PER_CHECKER_FN = 1000`,
  resets the counter, and restores the previous budget
  after the hook returns. Works in both sequential and
  parallel dispatch (the per-thread state is set on
  the ForkJoinPool worker, which is where Z3 calls
  actually happen).

## Tests

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/solver/Z3SolverTest.java`
(+3 tests, 8 → 11):

1. **`perThreadBudgetIsMoreRestrictiveThanGlobal`** —
   global = MAX_VALUE, per-thread = 2. First 2 freshSolver
   succeed; 3rd refused by per-thread budget.
2. **`resetThreadZ3QueryCountClearsThreadCounter`** —
   after a few freshSolver calls, resetThreadZ3QueryCount
   brings the per-thread counter back to 0.
3. **`setThreadZ3QueryBudgetReturnsPreviousValue`** —
   the save/restore API round-trips correctly.

## Status

* `fathom-dfa` test count: 663 → 666 (+3 R181). 0 fail.
* **R183 zlib benchmark** (dfa=16+bb=4+solver=16) was
  run with R181 active; 14:07 with 2703 findings. The
  1000-cap is generous enough that no real
  (checker, fn) pair hit it. (See R183 doc.)
* **R182 curl lib/ memory pressure** (running) uses
  R181 cap. Will validate that the per-thread cap
  doesn't break large-codebase analysis.

## Cumulative scorecard (post-R181, 61 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 4 R-docs
  (R172e+1 + R176 follow-up + R180 + R181)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 8 perf rounds
* 2 foundation/infra + 1 pre-existing-bug-fix
* 666 tests / 0 fail / 0 err / 1 pre-existing skip
* 4 checker 重构 + 1 defensive budget refinement

## Next steps

1. **R183 dfa=16/solver=16** (DONE in this round) — see
   R183 doc; the 1000-cap is not hit by zlib.
2. **R182 curl memory** (running) — verify R181 cap
   doesn't break large-codebase analysis.
3. **R180b** — libxml2 perf debugging (separate issue,
   not R181 related).
4. **Tune R181 cap** — empirically measure the 99th
   percentile Z3 query count per (checker, fn) on curl
   lib/; if 1000 is too low or too high, adjust.
