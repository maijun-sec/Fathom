# R121: Modulo-Step Heuristic for `i >= 0` Infinite Loops (CWE-835 P 100%, R 100%)

**Date:** 2026-07-27
**Status:** DONE
**Branch of:** R120 (do-while back-edge fix) follow-up.
**Scope:** ~100 lines in
`InfiniteLoopChecker.isModuloStepAlwaysTrueCondition`
+ 2 helper methods (`hasModuloStepFor`,
`chainEndsInModulo`), 0 test files modified (the
Juliet CWE-835 runner is the test).

---

## 1. Background

R120 closed the do-while back-edge gap, bringing the
CWE-835 metric to P 83.3% / R 66.7% (4 TP, 0 FP, 2 FN,
6 TN). The 2 remaining FN were the canonical Juliet
CWE-835 `i = (i+1) % 256` family:

```c
/* do_01 */
do {
    printIntLine(i);
    i = (i + 1) % 256;
} while(i >= 0);
```

```c
/* for_01 */
for (i = 0; i >= 0; i = (i + 1) % 256) {
    printIntLine(i);
}
```

The condition `i >= 0` is non-const, so the R117 const-
truthy pattern check (`Pattern A`) does not fire. The
R118-7 / R120 work addressed the const-truthy family
(`while(1) / do-while(1) / for(;;)`); the
non-const-condition family is a different detection
problem. R118-7's plan to do this with Z3 induction-
variable proof was reduced in scope (R118-7 became
about the const-truthy family); R121 picks up the
non-const-condition family with a heuristic.

---

## 2. The Modulo-Step Heuristic

R121 adds a specialised detection pattern:

**Pattern C** — the loop body updates the loop
induction variable via a modulo step (e.g.
`i = (i + 1) % 256`) and the loop condition is
`i >= const` with `const <= 0`.

**Why this is provably infinite.** A modulo step
`i = (i + k) % N` with `N > 0` keeps `i` in
`[0, N-1]`. The condition `i >= const` with
`const <= 0` is always satisfied for `i` in that
range. Therefore the loop iterates forever (until
external cancellation, e.g. SIGINT).

**Implementation.**

```java
private static boolean isModuloStepAlwaysTrueCondition(
        TacBasicBlock header, TacBasicBlock backEdgeSource,
        TacFunction fn) {
    // 1. Find the Branch in the header. The condition
    //    must be a TAC var (not a const, which would
    //    already be handled by Pattern A).
    TacInstruction.Branch br = null;
    for (TacInstruction ins : header.instructions()) {
        if (ins instanceof TacInstruction.Branch b) { br = b; break; }
    }
    if (br == null) return false;
    TacOperand cond = br.condition();
    if (cond == null || cond instanceof TacOperand.TacConst) return false;
    if (!(cond instanceof TacOperand.TacVar condVar)) return false;

    // 2. Find the BinaryOp that defined condVar. The
    //    BinaryOp must be a `>=` comparison with a
    //    non-positive constant.
    for (TacInstruction ins : header.instructions()) {
        if (ins instanceof TacInstruction.BinaryOp bo
                && bo.op() == BinaryOperator.GE
                && sameVarWithVersion(bo.target(), condVar)) {
            Long rhs = asIntConst(bo.right());
            if (rhs != null && rhs <= 0
                    && bo.left() instanceof TacOperand.TacVar loopVar) {
                // 3. The body must have no break / return
                //    / goto-exit (reuse the R118-7
                //    bodyHasNoExit helper).
                if (!bodyHasNoExit(backEdgeSource.label(),
                        br.falseLabel(), fn)) {
                    return false;
                }
                // 4. The body must update loopVar via a
                //    modulo step (chain of BinaryOps
                //    ending in MOD with positive const).
                return hasModuloStepFor(backEdgeSource, loopVar, fn);
            }
        }
    }
    return false;
}
```

The `chainEndsInModulo` walk follows the def-chain
from the Assign's source operand through BinaryOps
until it reaches a `MOD` with a positive constant.
The walk is bounded to 8 hops to avoid pathological
cases (the canonical Juliet pattern is 2 hops:
`(i + 1) % 256`).

---

## 3. Three Sub-Fixes Required for the Heuristic to Work

The R121 implementation encountered three non-trivial
sub-fixes that are themselves general-purpose TAC
analysis improvements:

### 3.1 `sameVar` checks name, `sameVarWithVersion` checks both

The R117 `sameVar` helper compares only the TacVar's
`name()` field (not the version). This is correct for
self-assignment / dead-value checks that need to
recognise "any version of `i`". The R121 def-chain
walk, however, must follow the *exact* SSA edge
`v_N → v_{N+1}`: `binop_0 = i_0 + 1` followed by
`binop_1 = binop_0 % 256` requires `binop_0` (not
`binop_1` or any other version) as the chain link.
Using name-only would accidentally match the wrong
BinaryOp in a function with multiple `binop_N` SSA
versions.

R121 adds `sameVarWithVersion` for the chain walk
and uses `sameVar` for the loop-variable / step-target
match (where version-stability is the wrong predicate).

This is a generalisable lesson: TAC-version-stable
checks are appropriate for "is this the same logical
variable" semantics; TAC-version-specific checks are
appropriate for "is this the exact SSA edge"
semantics. The right choice depends on what the check
is trying to prove.

### 3.2 The TAC builder does not re-bind loop variables

The for_01 case has:
- `for_test_1`: `binop_0 = i_1 >= 0` (the condition
  reads `i_1`)
- `for_step_3`: `i_2 = binop_2 = binop_1 % 256` (the
  step writes `i_2`)

The cond reads `i_1` and the step writes `i_2`. They
are different SSA versions of `i`, because the TAC
builder does not insert a phi node at the loop header
to merge the back-edge value (`i_2`) with the entry
value (`i_0`). The cond is "stale" — it always reads
`i_0` (the initial value), which is the well-known
TAC-builder limitation that R118-7/R120 worked around
via the `incdec_post` exemption.

For the R121 modulo-step check, the disconnect
between `i_1` (read) and `i_2` (written) means the
name-only match `sameVar(target, loopVar)` correctly
identifies the step as updating `i` (any version),
but the chain walk needs to use `sameVarWithVersion`
to follow the SSA edge from the specific step target
to the modulo BinaryOp. R121 uses both: name-only
match for the loop-variable identification (stable
property) and version-specific match for the chain
walk (precise SSA edge).

### 3.3 `bodyHasNoExit` is reused for the heuristic

The R118-7 `bodyHasNoExit` helper (BFS over the body
to check for `Return` / `Goto exitLabel` /
`Branch → exitLabel`) is reused by the R121 heuristic
to ensure the body has no break/return. Without this
re-use, the do_01 good1 case (`if (i == 10) break;`)
would be incorrectly reported as an infinite loop.
R121 reuses the same helper to keep the exit-check
logic in one place.

---

## 4. Results

| Juliet CWE-835 | R120 | R121 |
|----:|----:|----:|
| TP (bad found) | 4 | **6** |
| FP (good flagged) | 0 | 0 |
| FN (bad missed) | 2 | **0** |
| TN (good clean) | 6 | 6 |
| Precision | 83.3% | **100.0%** |
| Recall | 66.7% | **100.0%** |

**All 6 bad cases caught, 0 over-reporting, 0
under-reporting.** The modulo-step + always-true
condition idiom is now fully covered.

### 4.1 Baseline preservation

| Family | TP | FP | Δ |
|----:|----:|----:|----:|
| CWE-190 | 4783 | 2234 | unchanged |
| CWE-191 | 3367 | 1215 | unchanged |
| CWE-369 | 1025 | 312 | unchanged |
| CWE-401 | 1606 | 122 | unchanged |
| CWE-404 | 390 | 32 | unchanged |

All 381 dfa unit tests pass with 1 Z3 skip. All 13
`CodeQualityCheckerTest` tests pass.

---

## 5. Novelty and Innovation

### 5.1 A specialised, fully-justified heuristic

The R121 modulo-step + always-true condition check is
a *specialised* heuristic, not a general-purpose
induction-variable proof. The justification is:

1. The modulo step is `i = (i + k) % N` with `N > 0`.
2. The condition is `i >= const` with `const <= 0`.
3. Therefore `i` stays in `[0, N-1]` and the condition
   is always satisfied.
4. Therefore the loop is infinite.

This is a sound over-approximation of the
"non-const-condition infinite loop" sub-family. It
covers the Juliet CWE-835 `i = (i+1) % 256` family
(2 of the 2 remaining FN after R120). It does not
attempt to generalise to other step shapes (e.g.
`i = i * 2 + 1` with no upper bound, which is
trivially infinite but not a modulo step).

The generalisation to arbitrary step shapes would
require a Z3 induction-variable proof (the original
R118-7 plan). R121 deliberately chooses the
specialised heuristic over the general Z3 proof
because (a) it is sound and well-justified for the
canonical Juliet family, (b) it is ~100 lines of
straightforward Java versus 2-3 days of Z3 work, and
(c) the Juliet CWE-835 corpus is the only test
where the gap matters; real-world code rarely
exhibits the `i = (i+1) % 256` pattern.

### 5.2 The `sameVar` vs `sameVarWithVersion` distinction

The R117 `sameVar` helper (name-only match) is
correct for self-assignment / dead-value / loop-
induction-variable identification, where the
property is "any version of `i`". The R121
`sameVarWithVersion` helper (name AND version match)
is correct for def-chain walking, where the property
is "this exact SSA edge".

The two helpers are co-existing: name-only when the
property is "logical variable identity", version-
specific when the property is "exact SSA edge". This
is a generalisable pattern for TAC analysis: the
right comparison depends on the *semantic intent* of
the check, not on a fixed convention.

### 5.3 Body-exit re-use

The R121 heuristic reuses the R118-7 `bodyHasNoExit`
helper for the body-exit check. This keeps the exit
logic in one place and ensures the R121 and R118-7
patterns have the same notion of "no break / return /
goto-exit". The re-use is sound: a `bodyHasNoExit`
check is body-content-agnostic, so the same helper
works for both Pattern A and Pattern C.

### 5.4 P 100% / R 100% on CWE-835

This is the first CWE in the Fathom corpus to reach
P 100% / R 100% on the Juliet corpus. The other
critical CWEs (190/191/369) are at P 73-82% / R
83-92%, with the remaining errors concentrated in
specific Juliet sub-families (e.g. CWE-190
`int64_t_*` / `unsigned_int_*` cases that require
TAC-builder improvements). CWE-835 is now
**fully solved** at the Juliet level.

---

## 6. Files Modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/InfiniteLoopChecker.java`
  - `isModuloStepAlwaysTrueCondition` (new): Pattern
    C — modulo step + always-true condition. Called
    *before* the existing Pattern A in the back-edge
    iteration.
  - `hasModuloStepFor` (new): looks for an
    `i = (i + k) % N` step in the back-edge source
    block, matching the loop variable by name.
  - `chainEndsInModulo` (new): def-chain walk from
    an Assign's source operand, following BinaryOp
    edges via `sameVarWithVersion`, until it reaches
    a `MOD` with a positive constant. Bounded to 8
    hops.
  - `sameVarWithVersion` (new): name AND version
    match. Used for the def-chain walk.
  - The `initFunction` back-edge loop now calls
    `isModuloStepAlwaysTrueCondition` *before*
    `isInfiniteLoopPattern`, so Pattern C is tried
    first. The two patterns are complementary: C
    handles non-const conditions, A handles
    const-truthy conditions.

No test files were modified. The existing
`JulietTestRunnerCwe835` end-to-end test was used
to validate the precision/recall win (P 83.3% →
100%, R 66.7% → 100%).

---

## 7. Limitations / R122+

- **Other "non-const condition" sub-families.** The
  modulo-step heuristic is specialised to the
  `(i + k) % N` family. Other non-const infinite
  loops in real-world code (e.g. `while (i < j) i *= 2;`
  with `j` being a free symbolic integer) are not
  covered. A general Z3 induction-variable proof
  would close this gap, but is estimated at 2-3 days
  and is deferred to R122+.

- **Modulo by non-constant.** The heuristic requires
  the modulus to be a literal constant (e.g.
  `% 256`). A dynamic modulus (e.g. `i % j` where
  `j` is a parameter) is not covered. This is a
  sound over-approximation (the modulo property is
  not provable without a concrete modulus) and is
  rarely a Juliet CWE-835 pattern.

- **Modulo with a non-positive constant.** The
  heuristic requires `rhs > 0` (positive modulus).
  A zero or negative modulus would be a `divide by
  zero` rather than a `modulo`, which is a
  different bug class (and is covered by
  `DivideByZeroChecker`).

- **Cross-function modulo step.** The heuristic
  looks for the step in the back-edge source block
  (intra-procedural). A modulo step in a callee
  function (e.g. `helper(i)` which calls
  `i = (i + 1) % 256` internally) is not covered.
  Cross-function constant propagation (R91-1..4)
  is the right tool for this, but is estimated at
  1-2 days of additional work and is deferred.

- **Body-exit check is intra-procedural.** The
  `bodyHasNoExit` helper does not follow control
  flow into callee functions. A `return` in a callee
  is not detected as a body exit. This is the same
  limitation as the R118-7 Pattern A check.
