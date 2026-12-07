# R172e+1 Z3 Query Budget (2026-08-02)

## Goal

Bound the worst case: a runaway loop in a checker or a
pathologically complex function shouldn't make the analyzer hang.
Add a Z3 query counter + budget so the engine can cap the
number of `freshSolver()` calls per run, falling back to
"no finding" when the budget is exceeded.

## Background

* The R172d perf-combo gives 5.13x speedup on curl lib/ by
  parallelizing Z3 work across bbPool workers. Each worker
  borrows a Z3 Context from the shared pool, builds a solver
  via `freshSolver()`, runs `check()`, and returns the
  context. The check is bounded by `defaultTimeoutMillis()`
  (30s default), so a single Z3 call cannot hang.
* But there is NO bound on the NUMBER of Z3 calls. A
  pathologically complex function with thousands of
  `SuspiciousPath` instances can make thousands of Z3 calls.
  Each one is bounded by 30s, so 1000 calls × 30s = 8 hours.
  In practice the calls are fast (mean ~10ms), but a
  pathological case can still take 30s × N.
* R172e+1 Z3 budget adds a per-run cap. Default is
  `Integer.MAX_VALUE` (no cap), the engine sets a smaller
  value (e.g. 1M) on `run()` start, and `freshSolver()` returns
  `null` when the cap is exceeded.

## Implementation

`Z3Solver.java` (3 changes):

1. **Counter & budget**:
   * `z3QueryCount: AtomicInteger` — cumulative count.
   * `z3QueryBudget: AtomicInteger` — cap. Default
     `Integer.MAX_VALUE`.
2. **API**:
   * `getZ3QueryCount()` — read counter.
   * `resetZ3QueryCount()` — clear counter.
   * `setZ3QueryBudget(int)` — set cap.
   * `getZ3QueryBudget()` — read cap.
3. **Hook in `freshSolver()`**:
   * Before opening a Z3 solver, call `tryConsumeZ3Query()`.
   * If false, return `null` (caller falls through to the
     no-finding path).
   * On success, increment counter. On `mkSolver` failure,
     roll back the increment so a refused query doesn't
     permanently block the budget.

`AnalysisEngine.java` (1 change):
- `run()` calls `Z3Solver.resetZ3QueryCount()` at startup so
  each engine run starts with a clean counter. Budget default
  is `Integer.MAX_VALUE` (no cap) until a per-(checker,
  function) cap is wired in a follow-up round.

## Tests

`Z3SolverTest.java` (+3 tests, 5 → 8):

1. **`queryCounterIncrementsOnFreshSolver`**: counter
   increments on each successful `freshSolver`. When Z3 is
   missing, `freshSolver` returns null BEFORE touching the
   counter (delta == 0); when Z3 is present, delta == 2
   for 2 calls.
2. **`queryBudgetCausesFreshSolverToReturnNull`**: when
   budget=2, first 2 `freshSolver` calls succeed, 3rd
   returns null and the counter caps at 2. When Z3 is
   missing, all 3 return null and the counter stays 0.
3. **`resetZ3QueryCountClearsCounter`**: after a few
   `freshSolver` calls, `resetZ3QueryCount()` brings the
   counter back to 0.

Existing R172e+1 path-cache tests still pass (cache is
transparent to the counter).

## Status

* `fathom-dfa` test count: 651 → 654 (+3). 0 fail / 0 err /
  1 pre-existing skip.
* zlib benchmark running (dfa=8 + bb=4 + solver=8).
* Defensive only: the budget default is `Integer.MAX_VALUE`,
  so the budget has NO effect unless the engine sets a
  smaller value. This is intentional: a hard cap on every
  run would block the legitimate ~58K-query curl scan.

## Future work

* **Per-(checker, function) budget**: the recommendation was
  "1000 queries/checker/function". This requires the engine
  to save/restore the counter around each checker dispatch.
  Deferred to a follow-up round because the current global
  budget is the harder one to enforce (a single bad function
  can blow up the whole run).
* **Tighter default**: empirically measure the 99th-percentile
  Z3 query count on curl and set the default cap at
  percentile × 2. If real-world scans never hit the cap, the
  default is safe.
* **Per-thread accounting**: bbPool workers each have their
  own ThreadLocal Z3 Context. If we want per-worker budgets
  (instead of the current global one), switch the
  `z3QueryCount` to a `ConcurrentHashMap<Long, AtomicInteger>`
  keyed by thread id.

## Cumulative scorecard (post-R172e+1, 58 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 9 perf rounds (R171a, R172a, R171c.1, R177, R178, R171b2,
  R172d-perf-combo, **R172e+1 path cache**, **R172e+1 Z3
  budget (defensive)**)
* 1 foundation/infra (R172e NPD pre-filter)
* 654 tests / 0 fail / 0 err / 1 pre-existing skip
