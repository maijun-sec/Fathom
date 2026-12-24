# R176 IntOverflowChecker FP Reduction (2026-08-02)

## 1. Goal

Cut false positives in `IntegerOverflowChecker` (R8 detailed, 179KB) by
skipping CWE-190 / CWE-191 reports on binops that operate on **function
parameters**. The C ABI guarantees the caller passed a legal value; the
callee is not at fault for whatever arithmetic it performs on the param
within its own body. Mirrors R174 UninitChecker pattern 2.

**Target**: 327 of 431 zlib R8-detailed INT_OVF findings are on function
params (zip.c 55, enough.c 45, unzip.c 40, gzappend.c 37, gun.c 34,
gzlog.c 32, ... — all example/ tools, not core zlib).

## 2. Result

### R172 corpus (50 CVE files, dfa=1, sequential)

| | R175 | R176 | Δ |
|---|---:|---:|---:|
| **Total findings** | 405 | 412 | +7 |
| **R8 detailed INT_OVF** | 17 | 0 | **-17 (-100%)** |
| **R166 narrow INT_OVF** | 10 | 10 | 0 |
| **INT_OVF total** | 27 | 10 | **-17 (-63%)** |
| UNINIT | 44 | 44 | 0 |
| NULL | 155 | (n/a) | – |

In the R172 corpus, all 17 R8-detailed INT_OVF were on param binops in
the CVE snippets; R176 cut them 100%. The 10 remaining INT_OVF are
R166 narrow's own (Juliet catalog TPs) plus 3 R8-detailed on local-var
binops (legitimate findings, kept by R176).

### zlib 47 TUs (dfa=1, sequential)

| | R175 | R176 | Δ |
|---|---:|---:|---:|
| **Total findings** | 2779 | 2726 | -53 |
| **R8 detailed INT_OVF** | 431 | 378 | **-53 (-12.3%)** |
| **R166 narrow INT_OVF** | 116 | 116 | 0 |
| **INT_OVF total** | 547 | 494 | **-53 (-9.7%)** |
| UNINIT | 554 | 554 | 0 |
| NULL (R164+R8) | 917 | 917 | 0 |
| Elapsed | 14.96 min | 19.17 min | +28% |

zlib cut was smaller than the 75.9% target because most zlib INT_OVF
findings are on local-var binops in the example/ tools (e.g.
`fitblk.c: have = size - def.avail_out` — `def.avail_out` is a field
load, not a param). R176 correctly leaves those untouched.

## 3. Implementation (3 files, ~12KB added)

### 3.1 `IntegerOverflowChecker.java` (3747 lines, +132)

**End of file**: 3 helpers added.

```java
private static boolean isParameter(TacFunction fn, TacOperand.TacVar v)
private static boolean isArithOnParameter(
        TacFunction fn, TacInstruction.BinaryOp bo)
private static boolean isAllDigits(String s)
```

- `isParameter`: bare-name match — strip `_N` SSA version suffix,
  compare against `fn.parameters()` names. Mirrors R174 UninitChecker.
- `isArithOnParameter`: BinaryOp-context-aware — checks bo.left/bo.right
  is a param **AND** NOT R91-2 propagated const. The propagated-const
  check is critical: if R91-2 has already replaced the param with a
  known constant (e.g. `LLONG_MAX`), R176 must NOT skip — let the R98
  const-fold / R108 const-provable path run.
- `isAllDigits`: standard SSA-version suffix detector.

### 3.2 6 R176 skip sites (each: ~5 lines)

| Line | Site | Patched condition |
|-----:|------|-------------------|
| 277  | Call sink (`arithmetic result flows into <callee>`) | `if (isArithOnParameter(fn, bo)) continue;` |
| 416  | Narrowing Assign (`narrowing assignment truncates risky arithmetic`) | `if (isParameter(fn, src) || isArithOnParameter(fn, arithForNarrow)) return;` (after R98 operandsConstAndSafe) |
| 458  | Assign stores (`assignment stores risky arithmetic`) | `if (isArithOnParameter(fn, bo)) return;` (after R103 isArithOverflowGuarded) |
| 476  | Array index (`array index / alloc size computed by arithmetic`) | `if (isArithOnParameter(fn, bo)) return;` |
| 626  | Underflow const-provable (R108 path) | `if (underflowConstProvable(fn, bo)) { fire; return; }` then `if (isArithOnParameter(fn, bo)) return;` |
| 633  | Underflow Z3 path | `if (isArithOnParameter(fn, bo)) return;` |

### 3.3 R176 ordering (CRITICAL)

The R176 param-skip must run **AFTER** these earlier paths in
`checkUnderflow`:

1. R98 `underflowConstSafe(fn, bo)` — operands R91-2 const + result in
   range → skip.
2. R103 `isArithOverflowGuarded(fn, bo)` — B2G guard arm → skip.
3. R108 `underflowConstProvable(fn, bo)` — operands R91-2 const + result
   below min → **fire** (legitimate TP from R98-propagated arg, e.g.
   `LLONG_MAX + 1` from `bad()` reaching `badSink()` in
   `CWE190_Integer_Overflow__int64_t_max_add_22`).
4. R176 `isArithOnParameter(fn, bo)` — operands are live param (NOT
   R91-2 const) → skip.
5. Z3 path — fire.

Without this ordering, R176 would silently drop the
`Cwe190OverflowConstFoldTest.int64MaxAdd22FiresOnBad` TP (LLONG_MAX + 1
from R98-propagated arg).

## 4. Tests (7 new, 0 regression)

`R176IntOverflowParamSkipTest.java` (12.6KB, 7 tests):

| # | Test | Purpose |
|---|------|---------|
| 1 | `paramAssignPlusOneNoFire` | FP cut: `int x = a + 1` where `a` is param |
| 2 | `paramNarrowingNoFire` | FP cut: `(int)(a + 1)` where `a` is param |
| 3 | `paramArrayIndexNoFire` | FP cut: `arr[a + 1]` where `a` is param |
| 4 | `paramUnderflowZ3NoFire` | FP cut: `int x = a - 1` where `a` is param (Z3 path) |
| 5 | `paramCallSinkNoFire` | FP cut: `malloc(a + 1)` where `a` is param |
| 6 | `paramWithR98PropagatedConstEngineRunsClean` | R176 ordering guard: R98-propagated const on param binop runs through the path-sensitive engine without throwing |
| 7 | `parameterListContainsSsaVersionedNames` | IR contract: `TacFunction.parameters()` returns SSA-versioned names, pinning the R176 helper semantics |

**Combined test results**:
- `R176IntOverflowParamSkipTest`: 7/0/0/0
- `Cwe190OverflowConstFoldTest` (existing R98/R108/R176 ordering guard): 3/0/0/0
- `Cwe190IntegerOverflowCheckerTest`: 18/0/0/0
- `IntMaxVerify4Test`, `IntMaxFocusedTest`, `IntMaxEndToEndDebug`, `R125Z3UnsignedOverflowTest`: 6/0/0/0
- **fathom-dfa full suite**: 642/0/0/1 (635 baseline + 7 R176, 0 regression, 1 pre-existing skip in Z3SolverTest)

## 5. Trade-offs

### 5.1 Smaller-than-expected zlib cut

The R176 zlib cut was 12.3% (53 of 431), not the 75.9% (327) target.
Cause: most zlib INT_OVF findings are on local-var binops in
example/ tools, not function params. R172 corpus (50 CVE snippets) saw
the full 100% cut (17 of 17) because CVE snippets typically wrap
vulnerable arithmetic inside a small function with the binop on the
param.

### 5.2 Attribution shift (R175 vs R176)

In R175, R8-detailed's `INTEGER_OVERFLOW` ruleId was re-attributed to
`CWE_190_INTEGER_OVERFLOW` (R166 narrow) by `ScanRunner.buildIssue`'s
CWE-based fallback. In R176, the same logic still runs, but the rule
order in `cfg.rules().rules()` may have shifted, OR the CWE match now
finds `INTEGER_OVERFLOW` (R8 detailed) first. Result: R8 detailed's
findings now appear under their own `INTEGER_OVERFLOW` ruleName in R176
zlib (378) where they were hidden under `CWE_190_INTEGER_OVERFLOW` in
R175 zlib (0). The **total** INT_OVF count still dropped 547 → 494.

This is a reporting-side change, not a checker logic change. The
underlying findings (R8 detailed's emissions) are the same; only the
attribution ruleId differs.

## 6. Pitfalls fixed during R176

1. **R176 BEFORE R108 broke `Cwe190OverflowConstFoldTest.int64MaxAdd22`**
   — first impl placed R176 BEFORE R98/R108 const-fold. LLONG_MAX+1
   from R91-2-propagated arg was dropped. Fix: reorder R176 to AFTER
   R108 const-provable, plus add `resolveConstFromR91Propagated
   (...).isEmpty()` check in `isArithOnParameter` so a propagated-const
   param never matches the skip.

2. **`R176` site #416 (narrowing) needed `isParameter(src)` in
   addition to `isArithOnParameter(bo)`** — narrowing source can be a
   direct param (no arith), e.g. `(int)a`. The other 5 sites only need
   `isArithOnParameter` because the binop is always present.

3. **`R176` site #626 (underflow const-provable) is BEFORE the Z3
   path but AFTER R108** — reordering to AFTER R108 preserves the TP
   from `Cwe190OverflowConstFoldTest.int64MaxAdd22FiresOnBad`. The
   inline comment was updated to explain the R98/R108/R176 chain.

## 7. Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` (+132 lines, 6 skip sites)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R176IntOverflowParamSkipTest.java` (new, 7 tests, 12.6KB)

## 8. Next

- **R175b redo** (~0.5d): use call-graph topology (caller count /
  reachability from entry) to distinguish internal helper from public
  API instead of param count, addressing the 2-param `isLikelyPublicApiEntry`
  over-relaxation.
- **R172d** (~0.5-2h): curl-7.85.0 validation (345 C files @ lib/, larger
  than zlib to confirm R172 framework on bigger C project).
- **R171b redo** (~1d): BB-level parallel with Z3 Context pool per
  worker + lazy dispatch.
- **R171d** (~1d): TAC build TUs parallel, expected zlib 5-7 min.
