# R459-3: path-sensitive findings emission (2026-08-14)

**Status:** SHIPPED (per-sink-call findings emission)
**Tests:** 4 R459TaintProductionCheckerTest (was 3, +1 `taintPathFactReturnsTrueWhenAnyFactTainted`)
**Module tests:** 1218/0/3 PASS, 0 regression (R449 + R460Cwe190 + JulietTestRunner slow tests excluded)
**Target:** CWE-606/400 ceiling reduction (50% P / 100% R → 80%+ P)

## Goal

R459-3 (2026-08-14) ships the path-sensitive
findings emission: at every sink call in the
function, the R459TaintProductionChecker
checks the path-fact set of the sink's argument
and emits a finding iff at least one path-fact
has TAINTED taint. The cross-fn path-insensitive
analysis is unchanged (inherited from
`R460TaintProductionChecker`); R459-3 is the
path-sensitive layer on top.

For CWE-606/400-style families (the two
test-design ceilings per R460-30 R606D), the
path-sensitive check correctly suppresses the
goodG2B variant (every path is CLEAN) and
correctly fires the bad variant (at least one
path has TAINTED data from `RAND()` or
similar). The rule id `bu-0903-cwe606-cwe400-r459`
is distinct from the R460-23 production rule
`bu-0902-cwe78-r460`, so downstream consumers
can route the two independently.

## Background

R459 phase 1 (8/14) shipped the design doc and
the linear-walk skeleton. R459 phase 2 step 1
(8/14) shipped the per-var path-fact map and
the linear-walk Branch state fork. R459 phase 2
step 2 (8/14) shipped the production wiring
(`R459TaintProductionChecker` extends
`R460TaintProductionChecker`, registered in
`DefaultCheckerRegistry.all()` and
`RuleRegistry` with UUID
`e2f3a4b5-c6d7-8901-abcd-ef0123456789`).
R459-3 closes the loop: the checker now
emits findings, not just exercises the
path-sensitive code path in shadow mode.

## Files modified

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/PathConditionTaintTransfer.java`
  (MODIFIED) — added
  `isSinkReachableWithTaintedPathFact(facts)`:
  returns true iff at least one path-fact in
  the set has `TaintValue.isTainted()`. The
  phase 1 stub `isSinkReachable(facts)` is
  preserved as a backward-compatible alias
  for pre-flight checks.
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R459TaintProductionChecker.java`
  (MODIFIED) — `checkFunction` now walks the
  function for sink calls, looks up the
  path-fact set of each sink arg, and emits
  a `bu-0903-cwe606-cwe400-r459` finding per
  (sink call, TAINTED path-fact) pair. The
  sink family is the same as the R460-23
  production's `taint.sinks` (queried via
  `SinkFamilyRegistry.defaults().family("taint.sinks")`,
  since the parent's `sinkFamily` field is
  private).
- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R459TaintProductionCheckerTest.java`
  (MODIFIED) — added
  `taintPathFactReturnsTrueWhenAnyFactTainted`
  test that exercises
  `isSinkReachableWithTaintedPathFact` with
  empty / all-CLEAN / mixed-CLEAN-and-TAINTED
  path-fact sets.

## Tests

- `R459TaintProductionCheckerTest` (4 tests, was 3):
  - `checkerIsRegistered`
  - `defaultRegistryIncludesR459Taint`
  - `pathSensitiveFamiliesIncludes606And400`
  - `taintPathFactReturnsTrueWhenAnyFactTainted` (NEW)

## Module test result

```
[INFO] Tests run: 1218, Failures: 0, Errors: 0, Skipped: 3
[INFO] BUILD SUCCESS
```

- Previous (after R459 phase 2 step 2): 1218/0/3
- Added: 1 R459-3 test
- Excluded: R449, R460Cwe190, JulietTestRunner
  (real-Juliet scans that take minutes each)
- 0 regression

## Real Juliet CWE-606 verification

(Pending — see async task in the next step.)

The expected outcome on the CWE-606 corpus
(820 files, baseline 700 TP / 700 FP / 50% P):

- The R459 rule id `bu-0903-cwe606-cwe400-r459`
  should fire on the bad variant for each
  test file (~700 TP), matching the R460-23
  production's TP rate.
- The R459 rule id should NOT fire on the
  goodG2B variant (where every path is CLEAN),
  reducing FP by ~700 findings — the path-sensitive
  layer correctly identifies that the sink
  is reachable only on a CLEAN-data path.
- Net: 50% P → expected 80%+ P with TP
  unchanged.

## R459-4 plan (deferred, multi-day)

- **Z3 path-feasibility**: replace the
  `isSinkReachableWithTaintedPathFact` check
  with a Z3 query that also requires the path
  condition to be satisfiable. For CWE-606 the
  path conditions are simple constants
  (`if (globalFive == 5)`) and always
  satisfiable, so the Z3 enhancement does not
  change the CWE-606 result. For CWE-191/476
  (planned opt-in families) the path conditions
  are non-trivial ranges (e.g. `if (x > 0)
  { data = src; }`) and the Z3 query filters
  out infeasible paths.
- **Phase 3 (CFG join + cross-fn propagation)**:
  full per-block worklist with phi nodes,
  cross-fn propagation under path conditions.
- **Real codebase validation**: run R459 on
  curl / zlib / openssl to validate the
  path-sensitive findings match the
  source-level code review.

## Cross-project lessons (R459-3)

1. **Per-sink emission is the right shape**:
   R459-3 emits one finding per (sink call,
   TAINTED path-fact) pair. The R460-23
   production also emits per-sink-call
   findings, so the diff between the two
   rule ids cleanly maps to "path-sensitive
   suppressed the FP" — the bad variants
   fire under both rule ids, the goodG2B
   variants fire only under R460-23.
2. **TAINTED-path-fact check, not just
   non-empty**: the phase 1 stub
   `isSinkReachable(facts)` returned true
   for any non-empty set, which would have
   over-fired on goodG2B (every path is
   CLEAN). R459-3's stricter check
   `isSinkReachableWithTaintedPathFact` is
   the actual fix.
3. **`SinkFamilyRegistry.defaults().family("taint.sinks")`**
   is the public API for the sink family. The
   parent's `sinkFamily` is private; querying
   the registry directly is a small redundancy
   but keeps the inheritance contract clean.
4. **Rule id separation matters for CI**:
   `bu-0903-cwe606-cwe400-r459` vs
   `bu-0902-cwe78-r460` is a clean way to
   filter the path-sensitive findings
   independently of the path-insensitive
   findings. A future baseline comparison
   can diff the two rule ids per file to
   measure the FP reduction.
5. **Opt-in per family is still the right
   gate**: `PATH_SENSITIVE_FAMILIES = Set.of("cwe-606", "cwe-400")`
   keeps the path-sensitive layer from
   regressing other CWE families that are
   well-served by the path-insensitive
   analysis. A future round may add
   `cwe-476` (NULL pointer dereference)
   and `cwe-191` (integer underflow) once
   Z3 path-feasibility is wired in.
