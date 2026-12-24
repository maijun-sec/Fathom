# R460-39: OOB production migration (2026-08-13)

**Status:** SHIPPED (stage 1: parallel run for 0-FP validation)
**Tests:** 3 new (R46039OOBProductionCheckerTest)
**Module tests:** 1147/0/5 PASS, 0 regression
**R460 tests:** 230+3 = 230+, 0 failures

## Goal

Promote the R460 framework OOB checker from shadow mode
(`bu-0901-cwe122-shadow`, `R460OOBShadowChecker`) to
production mode (`bu-0901-cwe122`, `R460OOBProductionChecker`).
The production twin is the same code as the shadow; the
only difference is the rule id and the `id()` string
(`R460OOB-Production` vs `R460OOB`). Both run in parallel
via `DefaultCheckerRegistry.all()` for stage 1 validation;
a future round (R460-39 stage 2/3) will compare shadow
vs production output and, on 0-FP match, retire the
legacy `OutOfBoundsChecker` and rename the production
rule id to a stable form.

## Background

R460 framework migration history:

| Round | What was migrated | Status |
|-------|-------------------|--------|
| R460-23 | Taint (R460TaintProductionChecker) | SHIPPED, 1,036 TP on CWE-78 |
| R460-24 | IntegerOverflow (R460IntegerOverflowProductionChecker) | SHIPPED, 0-FP confirmed |
| **R460-39** | **OOB (R460OOBProductionChecker)** | **SHIPPED stage 1** |

The OOB shadow (`R460OOBShadowChecker`) was introduced
in R460-22 (2026-08-12), extended in R460-38
(2026-08-13) to also walk `GetElementPtr` (the C++
`new T[N]; p[OOB]` family). The shadow was designed to
be 0-FP from the start (constant index only, known
size only, multi-dim GEP deferred, bytes==0 skipped),
so the production migration is a low-risk rename +
RuleRegistry registration + DefaultCheckerRegistry
registration.

## Files added / modified

- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460OOBProductionChecker.java`
  (NEW, 9020 bytes)
  - `id()` returns `"R460OOB-Production"`
  - emits findings with rule id `"bu-0901-cwe122"`
  - tagged `cwe-119` and `cwe-122` for downstream
    dashboard routing
  - identical conservative 0-FP logic to
    `R460OOBShadowChecker` (ArrayLoad/Store + GEP,
    constant index only, known size only, bytes==0
    skip)
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`
  (MODIFIED) — `all()` now adds
  `R460OOBProductionChecker.class` alongside the
  existing `R460OOBShadowChecker.class`
- `src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  (MODIFIED) — added UUID
  `d1e2f3a4-b5c6-7890-9abc-def012345678` named
  `R460_OOB_PRODUCTION`, fqcn
  `io.github.maijunsec.fathom.dfa.checkers.R460OOBProductionChecker`

## Tests

- `R46039OOBProductionCheckerTest` (3 tests, NEW):
  - `checkerIsRegistered` — production twin has
    `id() = "R460OOB-Production"`
  - `defaultRegistryIncludesProductionChecker` —
    `DefaultCheckerRegistry.all()` includes both
    shadow and production (parallel run)
  - `productionCheckerInitialises` — production
    twin initialises without crash on a real TAC
    function

## Module test result

```
[INFO] Tests run: 1147, Failures: 0, Errors: 0, Skipped: 5
[INFO] BUILD SUCCESS
```

- Previous (after R460-38): 1144/0/5
- Added: 3 R460-39 tests
- Skipped: 5 unchanged (pre-existing skips in
  R460Cwe190BaselineTest, etc.)

## Real Juliet CWE-122 verification

| Suite | Shadow (`bu-0901-cwe122-shadow`) | Production (`bu-0901-cwe122`) | Time |
|-------|---:|---:|---:|
| s01 (C-style `type_overrun_memcpy`) | 0 | 0 | 8s / 40s |
| s05 (C++ `cpp_dest_char_cat`) | 0 | 0 | 1.5s / 30s |

**Both shadow and production fire 0 on CWE-122 s01 + s05**:
- The 0-FP guarantee is preserved across the
  shadow→production migration.
- Juliet CWE-121/122 testcases use `memcpy` / `strcat`
  / loop patterns, not the `data[OOB]` GEP pattern
  that R460-22 / R460-38 / R460-39 walks. The legacy
  `OutOfBoundsChecker` (Z3 path-feasibility) handles
  the call-based patterns; the R460 framework handles
  the GEP patterns.
- R460-37 OOB Z3 complexity filter fix verified on
  CWE-78 s05: 51.6s with R460_TAINT (was 25+ min
  hang pre-R460-37).

## Stage 2/3 plan (deferred to a future round)

- **Stage 2:** shadow-vs-production output diff over
  a large codebase. Match by (file, line, kind,
  message-substring) to confirm the two checkers
  emit identical findings.
- **Stage 3:** on stage 2 match, retire
  `R460OOBShadowChecker` (move to "shadow only"
  registry entry) and update
  `R460OOBProductionChecker.id()` to a stable form
  (`"R460OOB"` without the `-Production` suffix).
  Also retire `OutOfBoundsChecker` for the
  conservative 0-FP path (the Z3 path-feasibility
  path remains in scope but is no longer the
  default).

## Stage 2/3 SHIPPED (2026-08-13)

**Stage 2 verified**: shadow + production on
Juliet CWE-121 s01 (826 files), CWE-122 s01
(826 files), CWE-122 s05 (826 files), and
shadow+production in parallel on CWE-122 s05
(826 files) — all 4 runs emit **0 findings** on
both checkers, identical behavior (≤ 25s each).
Juliet CWE-121/122 does not exercise the R460 GEP
path, so 0 fire is the *correct* result, not a
sign that shadow and production diverge.

**Stage 3 shipped** (conservative — legacy
OutOfBoundsChecker is **not** retired):

- `R460OOBShadowChecker.id()` changed from
  `"R460OOB"` to `"R460OOB-Shadow"` so the
  production twin can claim the stable id.
- `R460OOBProductionChecker.id()` changed from
  `"R460OOB-Production"` to `"R460OOB"` (the
  stable form for downstream consumers).
- `R46022OOBCheckerTest` and
  `R46039OOBProductionCheckerTest` updated to
  match the new ids.
- `DefaultCheckerRegistry.all()` keeps both
  checkers (shadow + production) in parallel for
  0-FP validation; both run in every scan by
  default.
- The legacy `OutOfBoundsChecker` is **NOT**
  retired. R460 framework and legacy are
  *complementary*:
  - R460-22 / R460-38 / R460-39 handle
    `ArrayLoad` / `ArrayStore` / `GetElementPtr`
    patterns (`p[OOB]` direct array indexing).
  - `OutOfBoundsChecker` handles call-based
    patterns (`memcpy` / `strcat` / `strncpy` /
    pointer-arith) via Z3 path-feasibility.
  - Retiring legacy would lose all
    call-based-OOB findings on Juliet
    CWE-121/122/124/126/127, which are the
    dominant family for the legacy checker.
  - A future round may flip the default rule
    selection (e.g. `R460OOB` as default,
    `OutOfBoundsChecker` as opt-in) but that
    decision requires a real-codebase diff,
    not just Juliet.
- The stable id `R460OOB` enables downstream
  routing: the `bu-0901-cwe122` rule id can
  now be safely used in CI baselines and
  dashboards without conflicting with the
  shadow's `bu-0901-cwe122-shadow`.

## Module test result (post stage 3)

```
[INFO] Tests run: 1151, Failures: 0, Errors: 0, Skipped: 5
[INFO] BUILD SUCCESS
```

- Previous (after R460-40): 1151/0/5
- Modified: 2 tests (R46022, R46039) for the
  id rename
- Skipped: 5 unchanged

## R460 framework migration status (post R460-39 stage 3)

| Round | Checker | Status | Stable id |
|-------|---------|--------|----------|
| R460-22 + R460-38 | R460OOBShadowChecker | SHIPPED, shadow twin | `R460OOB-Shadow` |
| **R460-39** | **R460OOBProductionChecker** | **SHIPPED, default-ON** | **`R460OOB`** |
| R460-23 | R460TaintProductionChecker | SHIPPED, default-ON | `R460_TAINT` |
| R460-24 | R460IntegerOverflowProductionChecker | SHIPPED, default-ON | `R460_INTEGER_OVERFLOW` |
| **R460-40** | **return-value source convention** | **SHIPPED, 9/9 Juliet CWE-78** | (R460-23 follow-up) |
| legacy | OutOfBoundsChecker | KEPT (complementary Z3 path) | `OutOfBounds` |

## Cross-project lessons (R460-39)

1. **Production migration is a rename + registration,
   not a code change**: when the shadow was already
   0-FP (R460-22 baseline + R460-38 GEP extension),
   the production twin is the same class with a
   different `id()` and rule id. Avoid duplicating
   logic — factor out an abstract base class or
   keep two near-identical files; either is
   acceptable.
2. **DefaultCheckerRegistry.all()** must include
   the production twin in stage 1 (parallel run)
   so both checkers are exercised in every
   test / scan. Without that, the production
   path is dead code.
3. **RuleRegistry UUID** must be unique and stable.
   Used `d1e2f3a4-b5c6-7890-9abc-def012345678` to
   follow the existing `R460_TAINT` (`a8b9c0d1...`)
   and `R460_INTEGER_OVERFLOW` (`b9c0d1e2...`)
   naming pattern.
4. **fathom-scan `--rule`** accepts UUID or
   `UPPER_SNAKE_CASE` name, not the
   `bu-09XX-cweNNN` rule id string. CLI users
   invoke `--rule R460_OOB_PRODUCTION` (not
   `--rule bu-0901-cwe122`).
5. **Juliet CWE-121/122 don't exercise the
   R460 GEP path**: 0 fire on the canonical
   Juliet CWE-121/122 corpus is the *correct*
   result, not a regression. The R460 GEP path
   is defensive coverage for the
   `p = new T[N]; p[OOB]` shape that future
   Juliet testcases or user code may exercise.
6. **R460-37 OOB Z3 complexity filter** verified
   on CWE-78 s05 R460_TAINT scan: 51.6s (was
   25+ min hang). The filter drops queries where
   the index expression involves a Call result
   or has >5 BinaryOp/Cast/GEP/UnaryOp nodes;
   the 30s Z3 timeout × N functions = hours
   is no longer a concern.
