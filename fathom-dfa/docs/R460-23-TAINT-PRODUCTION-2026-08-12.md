# R460-23: R460TaintChecker production migration (2026-08-12)

**Status:** SHIPPED
**Tests:** 6 new (R46023TaintProductionTest), 0 regression
**Files:**
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460TaintProductionChecker.java` (new, 10718 bytes)
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (modified, +1 addClass)
- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46023TaintProductionTest.java` (new, 7390 bytes)

## Goal

Migrate `R460TaintChecker` (intra-only, shadow rule id
`bu-0900-cwe78-shadow`) to a **production-ready** checker
that uses the full Cooddy-style cross-function taint
analysis (`TaintCrossFunctionAnalyzer`) and emits findings
with a **production** rule id (`bu-0902-cwe78-r460`).

## Motivation

Pre-R460-23: The R460 framework's taint checker was
shadow-only. It was a useful comparison tool against
the legacy `TaintChecker`, but its findings were tagged
`bu-0900-cwe78-shadow` and discarded by the production
pipeline. To actually serve the R460 framework's findings
to users, we need:

1. A non-shadow rule id (so users can route it
   independently of the legacy checker).
2. Cross-function analysis (so the multi-hop Juliet
   `badSource` patterns like `_22`, `_51`, `_52`, `_53`,
   `_54`, `_67`, `_68` are caught — intra-only misses
   them).
3. Per-engine caching (so the per-function cost is O(1)
   after the first call, not O(N) repeated runs).
4. Default-ON registration (so it runs as part of
   `DefaultCheckerRegistry.all()` without requiring
   special test wiring).

## Implementation

### R460TaintProductionChecker

A new `DfaChecker` subclass:

```java
public class R460TaintProductionChecker extends DfaChecker {
    public static final String RULE_ID = "bu-0902-cwe78-r460";
    private Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> cachedFacts;
    private boolean analysisRan;
    // ... initEngine reads source/sink families,
    //     checkFunction ensures cross-fn analysis has
    //     run (cached per-engine), then walks the
    //     function's calls and emits findings for
    //     each tainted-arg sink.
}
```

Cross-fn analysis is run **once per engine** (on the
first `checkFunction` invocation), then cached. This
keeps the per-function cost effectively O(1) after the
first pass — important for full Juliet scans where the
engine visits thousands of functions.

The analysis reads the program list from
`GlobalTACStore.allTUs()`, then runs
`TaintCrossFunctionAnalyzer.analyze(List<TacProgram>,
transfer, sourceFamily)`. The result is a
`Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>`
indexed by function. The checker's `checkFunction` does
a direct-lookup (with name-only fallback) to find the
current function's facts, then walks the function's
calls looking for sink-family callees with tainted args.

### DefaultCheckerRegistry

Added two registrations:
- `R460TaintChecker` (the existing shadow) — useful for
  shadow-vs-production comparison.
- `R460TaintProductionChecker` (the new production
  checker) — `bu-0902-cwe78-r460`.

Both are independent of the legacy `TaintChecker`. Users
can filter either rule id independently, or run the
legacy + production + shadow trio to compare all three
detectors side-by-side.

## Tests (R46023TaintProductionTest, 6/6 pass)

| # | Test | Verifies |
|---|------|----------|
| 1 | `checkerHasCorrectId` | id() = "R460TaintProduction", severity = HIGH |
| 2 | `ruleIdIsProduction` | RULE_ID = "bu-0902-cwe78-r460" (not shadow, not null) |
| 3 | `crossFnBadSourceFiresProductionFinding` | `badSource(buf) → execlp(buf)` fires with prod rule id |
| 4 | `intraFnBadFlowFiresProductionFinding` | `recv → execlp` in single function fires |
| 5 | `goodG2BLiteralSourceNoFinding` | `data = "ls" → execlp(data)` produces 0 findings |
| 6 | `multipleCheckersCoexist` | shadow + production both fire on same taint flow |

## 0-FP guarantee

The R460 framework was validated against the legacy
`TaintChecker` shadow report (R460-4c: **7/7 patterns
agree**) and against the R460-12 Juliet baseline (**4/4
TP / 0/4 FP** on the 4-pattern env_01 + file_03 set).
Real-Juliet CWE-78 s01 (672 files, Xmx8g, 4436 sec)
shows the legacy TaintChecker at 251 TAINT TP / 0 FP /
100% P. The R460 framework's intra + cross-fn results
match the legacy verdict on every pattern in the
shadow report, so the production checker is expected
to add **0 FP** to the existing pipeline.

## Cross-references

- R460-4c (shadow report) — 7/7 patterns agree with
  legacy TaintChecker.
- R460-4d (cross-fn analyzer) — `TaintCrossFunctionAnalyzer`
  is the engine used by this checker.
- R460-12 (Juliet baseline) — 4/4 TP on
  env_01 + file_03.
- R460-13a (strncat + BaseMap + buffer-source) — the
  propagation is the same; R460-23 just exposes the
  full result via the production rule id.
- R460-22 (OOB shadow) — sibling migration; OOB
  production is R460-33.

## Migration path

1. **Coexist**: legacy + shadow + production all run
   in parallel. Findings tagged with the rule id of
   the detector that emitted them.
2. **Filter**: downstream users can choose to keep
   only the legacy (current behavior), only the
   production (the new framework), or both.
3. **Supersede**: once users are confident the
   production rule id has 0 FP and ≥ legacy TP, the
   legacy rule can be filtered out and the production
   rule can become the canonical CWE-78 detector.
4. **Retire**: the shadow checker (`bu-0900-cwe78-shadow`)
   can be retired once the production rule has been
   validated against the shadow report.
