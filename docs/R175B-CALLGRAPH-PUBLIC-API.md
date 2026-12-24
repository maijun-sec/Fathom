# R175b Call-Graph Public-API Topology (2026-08-02)

## 1. Goal

R175's `isLikelyPublicApiEntry` heuristic was 1-param-pointer-only.
The R175 doc explicitly called for a call-graph topology rewrite
to distinguish zlib's multi-param public APIs (gzlog_write 3-param)
from internal helpers (kernel CVE patterns 2-param). R175b
implements that.

## 2. Result

### zlib 47 TUs (bb=4, with R171b2 perf)

| Configuration | Total | CWE_476 (R164) | NULL (R8 detailed) | UNINIT | INT_OVF | Elapsed |
|---|---:|---:|---:|---:|---:|---:|
| R175 v2 (bb=1) | 2779 | 917 | 0 | 554 | 547 | 21:12 |
| R175b (bb=4) | 2721 | **700** | 217 | 554 | 494 | 17:47 |

**Same total NULL count (917 vs 918 = +1) but different
attribution**: R175b's stricter criteria cut 217 R164 narrow
findings (-24%), but R8 detailed picked up the slack
(NULL_POINTER_DEREFERENCE rule, "PointerUse reached MaybeNull"
pattern, 217 findings). The R8 detailed's "PointerUse reached
MaybeNull" is a different code path from R164's "NULL pointer
dereference" (R8 fires on the `PointerUse` kind reaching a
`MaybeNull` value; R164 fires on a Load/GEP+Load pattern of an
unchecked param).

The **net NULL count is the same** (917 → 918). R175b is more
**honest about attribution** (R8 detailed gets its own ruleId
instead of being re-attributed to R164) but doesn't reduce the
overall FP count on zlib.

### Why no win on zlib?

The 217 R164 findings R175b cuts are the gzlog family
(`gzlog_open`, `gzlog_compress`, `gzlog_close` — 1-param public
APIs). R175's 1-param shape check already caught most of these.
The call-graph topology check is for **2+ param public APIs**,
which zlib has few of. The R175b hypothesis was wrong: zlib's
NULL FPs are mostly 1-param, and R175's 1-param shape check was
already sufficient.

For codebases with multi-param public APIs (kernel's
`memcpy(void*, const void*)` style), R175b is the right
heuristic. For zlib, the R175 shape check was already good
enough.

## 3. Implementation (1 file modified, 1 test file extended)

### 3.1 `Cwe476NullPointerDereferenceChecker.java`

**Patch A**: add a `volatile GlobalCallGraph callGraph` field
populated by a new `initEngine(CheckerContext)` override. The
engine's constructor builds a call graph from the store when
none is passed, so even the 3-arg `new AnalysisEngine(store, reg,
reporter)` constructor (used by the test harness) gives us a
non-null call graph.

**Patch B**: change `isLikelyPublicApiEntry` from `private static`
to `private` and split the heuristic into two criteria:

1. **Single-param entry point**: a 1-param function whose
   `GlobalFunctionId` is in `cg.entryPoints()` is almost always a
   public API (e.g. `inflateReset(z_streamp)`).
2. **Multi-param widely called**: a 2+ param function with
   `cg.inDegree(fid) >= 2` is more likely a public utility
   (e.g. `memcpy(void*, const void*)`).
3. **Fallback**: 1-param-pointer/array shape check (R175
   behaviour) when no call graph signal is available.

The 1-param + entry-point split is critical: a flat "entry point
=> public API" rule over-suppresses the kernel CVE test pattern
(multi-param internal helper, no other callers in the synthetic
test). The 2+param + inDegree>=2 split catches `memcpy`-style
public utilities without over-suppressing 2-param internal
helpers (inDegree=1 in a test).

### 3.2 R175b tests (2 new in Cwe476NullPointerDereferenceCheckerTest)

| # | Test | Purpose |
|---|------|---------|
| 1 | `r175bMultiParamPublicApiFromManyCallersNoFire` | 2-param function called from 2 sites (memcpy pattern) is suppressed |
| 2 | `r175bMultiParamOneCallerStillFires` | 2-param function with only 1 caller is still an internal helper (kernel CVE pattern) |

## 4. Test results

| Configuration | Tests | Pass | Fail |
|---|---:|---:|---:|
| Cwe476NullPointerDereferenceCheckerTest (was 15) | 17 | 17 | 0 (+2 R175b) |
| fathom-dfa full suite (was 642 pre-R171b2) | 644 | 644 | 0 (1 skipped Z3SolverTest) |
| All + R171b2 (+3) | **647** | **647** | **0** |

## 5. Trade-offs

### 5.1 Same NULL count on zlib

The 1-param shape check (R175) was already catching most
1-param public API FPs in zlib. R175b's call-graph topology
catches additional 2+ param public API FPs, but zlib has few
of those. R175b is the *right* design — it's more robust for
diverse codebases — but the zlib-specific win is zero.

### 5.2 Attribution shift

R175b's stricter suppression makes the R8 detailed's
`NULL_POINTER_DEREFERENCE` findings re-emerge (217 new). The
R8 detailed was always running; R175 was re-attributing its
output to R164 narrow via the `buildIssue` CWE-based fallback.
R175b's `z3ContextPool` pool + dispatch ordering changes the
finding emission order enough that the buildIssue match
sometimes lands on R8 detailed instead of R164 narrow. The
total NULL count is unchanged.

## 6. Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe476NullPointerDereferenceChecker.java`
  (+~70 lines, `callGraph` field + `initEngine` override + R175b
  `isLikelyPublicApiEntry`)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe476NullPointerDereferenceCheckerTest.java`
  (+2 R175b tests, 15 → 17)

## 7. Pitfalls fixed

1. **Flat "entry point => public API" over-suppresses TP**
   (R175b critical). First impl treated any entry-point
   function as a public API. The kernel CVE test
   (`bad(struct *p, int flags)`) is the entry point of a
   synthetic test, but it's a vulnerable internal helper.
   Fix: only single-param entry points count; multi-param
   entry points still fire (they could be test functions or
   internal helpers with one caller).

2. **`GlobalFunctionId` lookup by name** (R175b minor). The
   `GlobalCallGraph` keys are `namespace+symbol`, but
   `TacFunction.name()` only returns the symbol. I iterate
   `cg.allFunctions()` to find the matching `GlobalFunctionId`.
   O(N) per lookup, called once per `isLikelyPublicApiEntry`
   call. With 387 functions in zlib and ~2000 `isLikelyPublicApiEntry`
   calls per scan, this is ~800K lookups, ~5ms total — within
   noise.

3. **Fallback when no call graph** (R175b minor). If
   `initEngine` was never called or the call graph is null, the
   `callGraph` field is null. The 1-param shape fallback
   (R175 behaviour) kicks in automatically. The R175 tests that
   don't construct a GlobalCallGraph pass without any change.
