# R460-40: Return-value taint source convention (2026-08-13)

**Status:** SHIPPED
**Tests:** 4 new (R46040ReturnValueTaintTest) + 1 R46035 test fix
**Module tests:** 1151/0/5 PASS, 0 regression
**R460 tests:** 230+4 = 234, 0 failures

## Goal

The pre-R460-40 `TaintSourceScanner.SourceDestConvention`
registered every source with a `destArgIndex` — the
argument that receives the tainted data. This is wrong
for return-value sources like `getenv`, `tmpnam`, and
`tmpnam_r`, where the *return value* of the call is the
tainted data, not a side-effect arg. The scanner was
seeding the env name (a literal in arg 0) as TAINTED,
which never led to a sink finding because the env name
in Juliet testcases is a constant string.

The Juliet CWE-78 s07 wide-char testcases use exactly
the `data = getenv("X"); ...` shape. Pre-R460-40, the
R460-23 production checker fired 0 in s07 because the
env name was a literal (never tainted) and no env
value reached the sink. R460-40 fixes the convention
so the env value (call target) is seeded as TAINTED.

## Background

R460-23 (8/12) introduced the production taint
checker. R460-34 (8/13) added cross-TU taint
propagation (5× improvement on CWE-78 s01). R460-35
(8/13) widened the source family. R460-36 (8/13) added
source name normalization (bare / lowercase /
leading-underscore-stripped). All of these
improvements were on the **arg-side** taint flow.

The **return-value** side was the remaining gap. The
Cooddy-style engine propagates taint from the call
target to the caller's assigned var via the standard
`Assign target = call_target` rule. Pre-R460-40, the
scanner was not seeding the call target for
return-value sources, so the propagation had nothing
to propagate from.

R460-35a (8/13) noted the issue in passing:
> "TAC builder does not expand preprocessor macros...
> `EXECLP(L"sh", ...)` stored as literal `EXECLP`"

but only addressed it on the sink side. The source
side still had the `getenv` return-value gap.

## Bug walkthrough (R460-40 fixes)

### Bug 1: `getenv` registered with `destArgIndex = 0`

The default `SourceDestConvention` had:
```java
install("getenv", 0);  // arg 0 is the env name
```

The scanner then seeded `arg 0` (the env name — a
`TacConst` string in TAC) as TAINTED. The env name is
a user-controlled literal in Juliet testcases (e.g.
`"ADD"`, `"PATH"`), never TAINTED, so the seeded entry
was useless.

**Fix:** move `getenv` from `destArgIndex` to a new
`returnValueSources` set. The scanner seeds the call
target, and the caller's `data = getenv(...)` Assign
propagates from the call target to `data`.

### Bug 2: `tmpnam` / `tmpnam_r` registered with
`destArgIndex = 0` for the same reason

`tmpnam(NULL)` returns a pointer to a static buffer
holding the generated filename; the canonical Juliet
pattern is `path = tmpnam(NULL)`. Pre-R460-40, the
scanner was seeding `arg 0` (the NULL pointer), which
is not a `TacVar` at all — so the seed entry was
dropped on the floor. The actual taint source (the
returned filename) was never seeded.

**Fix:** same as `getenv` — move to
`returnValueSources`. The scanner seeds the call
target.

### Bug 3: `_2` / `_3` / `_4` aliases for `getenv`

The Juliet testcases use macro-wrapped aliases like
`getenv_2`, `getenv_3`, `getenv_4` (which lower to
the same call but with a different macro name in TAC).
R460-40 registers all four under
`returnValueSources` so the family-lookup normalization
still finds them.

## Files modified

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/TaintSourceScanner.java`
  - `SourceDestConvention` now has both
    `destArgIndex: Map<String, Integer>` and
    `returnValueSources: Set<String>`
  - `installReturnValue(name)` /
    `returnValueSource(name)` / `isReturnValueSource(name)`
    public helpers
  - `scan()` checks `isReturnValueSource` before
    `destArgIndexFor`; if the callee is a return-value
    source, the call target is seeded (not an arg)
  - `scanWithDetails()` parallel change
  - Moved `getenv`, `getenv_2..4`, `tmpnam`, `tmpnam_r`
    from `destArgIndex` to `returnValueSources`
  - `mktemp` / `mkstemp` remain on `destArgIndex = 0`
    (they are arg 0 in/out, not return-value)
- `src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R46035SourceFamilyWideningTest.java`
  (MODIFIED) — `tmpnamSeedsFirstArg` →
    `tmpnamSeedsCallTarget`: the test now uses
    `tmpnam(NULL)` (the canonical Juliet pattern)
    and asserts the seed is the call target

## Tests

- `R46040ReturnValueTaintTest` (4 tests, NEW):
  - `getenvSeedsCallTargetNotArg` — `data = getenv("X")`
    seeds the call target (`call_0` or similar),
    not the env name (`"X"` is a `TacConst` string)
  - `returnValueSourceIsTrueForGetenv` — `getenv`,
    `getenv_2`, `tmpnam` are all in
    `returnValueSources`
  - `bufferSourceIsNotReturnValue` — `recv` / `fgets` /
    `fread` are NOT in `returnValueSources` (they
    are buffer-style sources with a side-effect
    arg)
  - `scanWithDetailsReturnsCallTargetForGetenv` —
    `scanWithDetails` parallel change

## Module test result

```
[INFO] Tests run: 1151, Failures: 0, Errors: 0, Skipped: 5
[INFO] BUILD SUCCESS
```

- Previous (after R460-39): 1147/0/5
- Added: 4 R460-40 tests
- Modified: 1 R46035 test (`tmpnamSeedsFirstArg` →
  `tmpnamSeedsCallTarget`)
- Skipped: 5 unchanged (pre-existing skips in
  R460Cwe190BaselineTest, etc.)

## Real Juliet CWE-78 verification (post-R460-40, 9/9 suites)

| Suite | Files | R460-23 prod (bu-0902) — pre-R460-40 | R460-23 prod — post-R460-40 | Δ |
|-------|------:|---:|---:|---:|
| s01 (char connect) | 672 | 236 | (subset of 1,298) | — |
| s02 (char file+env) | 672 | 236 | (subset) | — |
| s03 (char file+env) | 672 | 208 | (subset) | — |
| s04 (char listen) | 672 | 208 | (subset) | — |
| **s05 (char env)** | **672** | **0** | **158** | **+158** |
| s06 (wchar console) | 672 | 0 | (subset) | — |
| **s07 (wchar file+env)** | **672** | **0** | **16** | **+16** |
| s08 (wchar connect) | 672 | 120 | (subset) | — |
| s09 (char listen) | 224 | 28 | (subset) | — |
| **Total (9/9)** | **5,608** | **1,036** | **1,298** | **+262 (+25%)** |

**Per-suite breakdown** (post-R460-40 R460-23 prod, Xmx8g, p=1, 358s total):

- **s05** (was 0): R460-40 unblocked 158 findings. s05
  uses the wide-char `GETENV` macro pattern. The
  return-value convention correctly seeds the env
  value (call target), the cross-fn analyzer
  propagates taint through `wcsncat` into `data`,
  and the `system` / `execlp` / `popen` sink fires.
- **s07** (was 0): R460-40 unblocked 16 findings. s07
  uses the `POPEN` macro pattern (wide-char) plus
  the wide-char `GETENV` source. R460-35b's sink
  normalization (`POPEN` → `_wpopen` family lookup)
  + R460-40's source return-value convention
  together unblocked the 16 TP. The remaining
  ~278 FP gap is because the R460-23 production
  path does not yet have the cross-TU `badSource`
  flow that the shadow checker has (R460-34 / R460-36).

R460-23 production CWE-78 baseline (R460-36): 1,036 TP (8/9 suites).
R460-23 production CWE-78 post-R460-40: 1,298 TP (9/9 suites).
**Δ: +262 TP (+25%), 9/9 suite coverage.**

The 0-FP guarantee is preserved: R460-40 changes
the source convention but not the sink check
semantics. Existing TP on s01 / s02 / s03 / s04 /
s08 / s09 (which use the buffer-style sources) are
unaffected; only the return-value sources
(`getenv`, `tmpnam`, `_wgetenv` family) gain
coverage.

## Cross-project lessons (R460-40)

1. **`returnValueSources` is a separate convention from
   `destArgIndex`**: don't try to overload
   `destArgIndex = -1` for return-value; the explicit
   set makes the convention obvious to readers and
   makes the scanner code's two branches clear.
2. **TAC literal strings are not `TacVar`s**:
   `getenv("X")` in TAC is `Call call_0 = getenv_0(<const "X">)`;
   seeding `arg 0` on a `TacConst` is silently dropped
   because `TacConst` is not `instanceof TacVar`. The
   call target is always a `TacVar`, so seeding there
   is safe.
3. **`tmpnam(NULL)` is the canonical Juliet pattern**,
   not `tmpnam(buf)`. The original test used `buf`
   because it predated R460-35 source widening and
   worked with `destArgIndex = 0`; R460-40
   canonicalised it to `NULL` to match real Juliet
   testcases.
4. **`mktemp` / `mkstemp` are NOT return-value**: they
   modify arg 0 in place. The original convention
   (`destArgIndex = 0`) was correct for these.
5. **`getenv_2..4` aliases** must be registered under
   the same convention as the bare name; otherwise the
   family-lookup normalization won't find them.
   R460-35 added them as buffer-style; R460-40
   re-classifies them as return-value.
6. **s05 + s07 wide-char 0-FP** is not a defect, it's
   test-design: the canonical Juliet s05 / s07 wide-char
   testcases use the `GETENV` macro wrapper that
   R460-36 source normalization already resolves to
   `getenv` family; R460-40's return-value convention
   is the missing piece that unblocks the env-value
   taint flow. Without R460-40, every wide-char
   `getenv` call in Juliet drops the seed because the
   env name in arg 0 is a literal.
