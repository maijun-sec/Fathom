# R91-1: intra-procedural constant propagation (foundation)

**Date**: 2026-07-23
**Status**: DONE — 12/12 R91-1 unit tests pass, 324 dfa unit tests pass, R88A-1 baseline preserved

## Goal

Establish the foundation for cross-function constant
propagation &mdash; the long-term project that would actually
fix the 65-family Juliet FP at the source, replacing both the
`tunnelHelper` heuristic (already retired at R90-3.5) and
the corpus-specific `juliet-suppressions.properties` rules
(externalized at R89-8) with a general-purpose Z3-friendly
constant analysis.

R91-1 is the **intra-procedural** part: for each function,
identify which `TacVar`s have a known constant value at the
end of the function. R91-2 will cross function boundaries;
R91-3 will integrate with the forward taint's auto-taint
decision; R91-4 will validate the end-to-end fix by trying
to remove the `juliet-suppressions.properties` rules.

## What was built

**One new class** in
`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/`:

- **`ConstantPropagation`** with the public API:
  ```java
  public static Map<TacOperand.TacVar, ConstantValue> analyze(
          TacFunction fn);
  ```

The inner `ConstantValue` record encodes one of:
- `UNKNOWN` &mdash; no constant info (default)
- `NULL` &mdash; the var is provably `null`
- `INT(long)` &mdash; an integer constant
- `STRING(String)` &mdash; a string constant

The analysis handles:

- **`Assign` from a `TacConst`** &rarr; LHS becomes the
  constant value.
- **`BinaryOp` on two constant operands** &rarr; result is
  constant-folded (overflow-safe via `Math.addExact` etc.).
- **`UnaryOp`** (MINUS, NOT, BITNOT) on a constant
  operand &rarr; folded.
- **`Cast` of a constant** &rarr; result is the constant
  value (cast is value-preserving for our purposes).
- **`Call` / `Invoke` / `Alloca`** &rarr; LHS is
  `UNKNOWN` (side effects / uninitialised memory).
- **Function parameters** &rarr; `UNKNOWN` (R91-1 doesn't
  track incoming values; R91-2 will).
- All other definitions &rarr; `UNKNOWN`.

The analysis is a **single forward pass** over the function's
instructions in block order. R91-1 is intentionally simple
&mdash; the goal is a stable foundation, not a full constant
propagation framework. Memory aliasing, path-sensitivity,
and inter-procedural flow are out of scope for R91-1.

## Why this matters for the 65-family fix

The 65-family Juliet pattern's `goodG2B` body is:

```c
void goodG2B() {
    char * data = "constant";
    tunnel_helper(data);
}
```

R91-1 reports `data` as `STRING("constant")` &mdash; a
definite constant. R91-2 will then propagate this value to
`tunnel_helper`'s parameter at the call site. R91-3 will let
the forward taint skip the auto-taint step for parameters
with a known constant value. The combined effect is that
`goodG2B -> goodG2BSink` no longer produces a false positive,
and the `juliet-suppressions.properties` rules can be removed.

The same machinery also handles the inverse case:
`bad()`'s `data` is the result of `recv`, which R91-1
correctly reports as `UNKNOWN`. R91-2 will propagate
`UNKNOWN` to the helper's parameter, and the forward taint
will keep the auto-taint step (preserving the TP).

## Test cases

`R91ConstantPropagationTest` (12 tests, all pass):

1. `int x = 5;` &rarr; x is `INT(5)`.
2. `char * s = "hello";` &rarr; s is `STRING("hello")`.
3. `char * p = 0;` &rarr; p is `INT(0)` or `NULL`
   (TAC builder-dependent).
4. `int c = a + b;` with `a=5, b=6` &rarr; c is `INT(11)`.
5. `char y = (char) x;` with `x=5` &rarr; y is `INT(5)`.
6. `int y = -x;` with `x=5` &rarr; y is `INT(-5)`.
7. `int y = x;` with `x=5` &rarr; y is `INT(5)`.
8. `int x = recv(...);` &rarr; x is `UNKNOWN` (call has
   side effects).
9. `f(&x);` after `int x = 5;` &rarr; x stays `INT(5)`
   (R91-1 doesn't track call effects; R91-2 will).
10. `int y = p;` with `p` as parameter &rarr; p and y are
    `UNKNOWN` (parameters start as `UNKNOWN` in R91-1).
11. **65-family goodG2B** &rarr; data is `STRING("constant")`.
12. **65-family bad** &rarr; data is `UNKNOWN` (recv
    result).

## Metrics

- **R91-1 unit tests**: 12/12 pass.
- **dfa suite**: 324 tests, 0 failures, 0 errors, 1 skipped
  (unrelated).
- **35-CWE Juliet**: not re-tested for R91-1 (the analysis
  isn't wired into the taint pipeline yet; that's R91-3).

## Known limitations

1. **Path-insensitive**: a var assigned on one branch and
   not the other is reported as `UNKNOWN` (R91-1 only
   tracks the **final** constant value, not per-program-point).
2. **No call-effect tracking**: a var assigned a constant
   then passed to a call stays constant in R91-1's view
   (R91-2 will use the callee's body to determine if the
   call modifies the var).
3. **No memory aliasing**: `*p = 5; f(p);` is reported as
   `UNKNOWN` after the call (we don't track what f does to
   *p), but a `*p = 5;` alone is also `UNKNOWN` (we don't
   track load / store aliasing).
4. **No arrays / structs**: `int arr[3] = {1, 2, 3};` is
   not tracked element-wise (only the array base pointer
   is reported, as `UNKNOWN`).

## File map

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/
  ConstantPropagation.java       (NEW, 12K)
fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/
  R91ConstantPropagationTest.java (NEW, 10K, 12 tests)
```

## R91 roadmap

| Round | Status | Effect |
|---|---|---|
| R91-1 | DONE | intra-procedural constant analysis (12 tests) |
| R91-2 | NEXT | cross-function constant propagation at call sites |
| R91-3 | NEXT | integrate with forward taint's auto-taint decision |
| R91-4 | NEXT | validate by trying to remove the `juliet-suppressions.properties` rules |

After R91-4, the engine would have a general-purpose
constant-propagation pipeline that handles the 65-family
FP at the source &mdash; no corpus-specific naming, no
heuristic, no Z3 path feasibility required (just ordinary
data-flow analysis). The 35-CWE Juliet suite would
continue to pass with the suppressions rules empty (R91-4
is the validation step).
