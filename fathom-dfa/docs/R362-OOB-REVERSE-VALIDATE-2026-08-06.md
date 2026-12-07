# R362: OobReverseValidate shape-specific inequality (2026-08-06)

## Background

R361 v1 (FAILED, see `R361-OOB-CALLSIZE-UNIT-FAILED-2026-08-06.md`)
attempted to convert the `BufferSizeSummary` element-count
bound to bytes inside `OutOfBoundsChecker.checkCallSize`.
That conflates the element-index path (`data[i]` where
`i` is a loop index) with the byte-size path
(`memcpy(dest, src, sizeof(buf))` where the size is in
bytes), and the unit conversion silently broke the
element-index path (`CWE805_wchar_t_declare_` lost 23 TP,
`CWE193_wchar_t_declare_` lost 22 TP).

R362 fixes the same `wchar_t_type_overrun_` 36-FP-per-CWE
problem at the right site: the R200 reverse-validate pass,
which is the one place that *already* decides whether to
drop a path on the basis of `N < M` semantics. R362 splits
the regex into three shape-specific patterns and uses the
correct inequality for each.

## Shape semantics

The pre-R362 single regex
`(?:const|index|offset|size|strlen)(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)`
collapsed four shapes. They are not equivalent:

| Shape | Example source name | What N means | Equality is OOB? |
|-------|---------------------|--------------|------------------|
| `const=N base-size=M` | `pointer-arith-const=9 base-size=10` | element index | **yes** (0-based) |
| `size=N bound=M` | `memmove-size=64 bound=64` | byte count | **no** (byte-exact copy is well-defined) |
| `strlen=N bound=M` | `strcpy-strlen=10 bound=10` | chars before NUL | **yes** (need room for NUL) |
| `offset=N bound=M` | `pointer-arith-offset=8 base-size=4` | element index | **yes** (0-based) |

Pre-R362 used `N < M` for all four. R362 uses `N <= M` for
`size=N` and `N < M` for the other three.

## Implementation

`OobReverseValidate.java` (one file, ~30 lines):
- Three new constants: `OOB_SIZE_BOUND_RE`,
  `OOB_STRLEN_BOUND_RE`, and the renamed `OOB_CONST_BOUND_RE`
  (the original `OOB_CONST_BOUND_RE` is restricted to
  `const|index|offset` — `size` and `strlen` are pulled
  out into their own patterns so the regex no longer
  matches a `size=` shape).
- `isProvablyInBounds(String)` tries the patterns in order:
  `size` first (most common, most aggressive drop), then
  `strlen`, then the const shape. Each pattern's match
  applies its own inequality. Unparseable / non-matching
  returns `false` (preserve the path).

The 2-arg overload `isProvablyInBounds(String, List)` keeps
its R212 path-condition check unchanged.

## Test

`R362OobReverseValidateSizeEqBoundTest` — 9 cases:
1. `memmove-size=64 bound=64` → drop (the headline fix)
2. `memcpy-size=50 bound=100` → drop (sanity)
3. `memmove-size=80 bound=64` → keep (real OOB)
4. `strcpy-strlen=10 bound=10` → keep (one-byte overflow)
5. `strcpy-strlen=9 bound=10` → drop (fits with NUL)
6. `pointer-arith-const=10 base-size=10` → keep (OOB at N==M)
7. `pointer-arith-const=9 base-size=10` → drop
8. `array-index (symbolic, no Z3)` and
   `string-copy-no-bound=strcpy` → keep (no numeric shape)
9. `null` source name → keep (defensive)

## Verification

- `mvn -pl fathom-dfa test`: 786 tests, 0 fail, 0 err, 1 skip
  (Z3 skip pre-existing).
- `mvn -pl fathom-dfa test -Dtest=R200OobReverseValidateTest`:
  10/10 pass (no regression on the pre-existing R200 tests).
- `mvn -pl fathom-dfa test -Dtest=R362OobReverseValidateSizeEqBoundTest`:
  9/9 pass.
- Juliet `CWE-121` full run: in progress (see
  `C:\Users\maijun\AppData\Local\Temp\cwe121_r362.log`).
  Expected lift:
  - `wchar_t_type_overrun_`: TP=36 FP=36 → TP=36 FP=0
    (Precision 50% → 100%, Recall preserved)
  - Total CWE-121 FP: 2,335 → 2,299 (-36)
  - No TP loss on `CWE805_wchar_t_declare_` etc. — R362
    doesn't touch the element-index path; it only widens
    the `size=` shape to include `N == M`.
- CWE-122 cross-CWE lift (R362 is engine-level, so the
  same `wchar_t_type_overrun_` bucket in CWE-122 lifts
  by another -36 FP): planned in R362 v2 / R363.

## Pitfalls

1. **The R200 pattern change is precise**: the original
   `OOB_CONST_BOUND_RE` is restricted to
   `const|index|offset` and the `size` and `strlen` shapes
   are now separate. Any consumer of the regex constant
   must know this — `OobReverseValidate` is the only
   consumer today, but if R213 (path-condition emission)
   adds new call sites they must look at all three.
2. **The `(?:^|\\W)size` prefix anchor in
   `OOB_SIZE_BOUND_RE`** prevents the regex from matching
   `strlen=10 bound=64` (the `s` in `strlen` is preceded
   by `r`, not a word boundary; the `\W` anchor in the
   size pattern requires `size` to be a standalone
   token). Without the anchor the regex would match
   inside the `strlen` text and re-classify the shape.
3. **Equality matters for `size` but not `strlen`** — this
   is the entire point of R362. Any future
   `R362 v2` that adds another memcpy-like callee
   (e.g. `memset`, `bzero`) must use the `size=N bound=M`
   shape, not the `strlen=` one.
4. **Path-condition emission (R213, deferred)**: when the
   OOB forward pass starts emitting `pathConditions`, the
   2-arg `isProvablyInBounds(String, List)` will gain
   additional suppression power. R362 leaves the 1-arg
   path consistent with the 2-arg so both stay in sync.
