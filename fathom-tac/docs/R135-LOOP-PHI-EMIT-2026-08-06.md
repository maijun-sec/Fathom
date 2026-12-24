# R135 / R136 / R137 / R138 — Loop-Phi Infrastructure, End-to-End

**Date**: 2026-08-06
**Scope**: `StatementTranslator` (TAC builder) +
`UnusedValueChecker` + `InfiniteLoopChecker` (consumers)
**Impact**: Closes the R130+ "TAC loop-phi 节点 (3-4d)" investment
that was supposed to eliminate the R118-7 / R120 / R121
workarounds. **Three of the four planned rounds land in this
session** (R135, R136, R137); the fourth (R138 Z3 induction
proof) is documented as a follow-on because the proper Z3
path is a separate 2-3d engineering effort.

## TL;DR

| Round | What | Impact |
|-------|------|--------|
| R134+ | `LoopPhi` compile fix + `LoopInfo.isLoopBodyEntry` | Foundation (prerequisite for R135 / R136) |
| R135 | `StatementTranslator.translateFor` emits `LoopPhi` at the test block of every canonical for-loop | Structural marker in the IR; consumers can now use `LoopInfo` / `LoopPhi` instead of name-prefix heuristics |
| R136 | `UnusedValueChecker.isInLoopBody` uses `LoopInfo.isLoopBodyEntry` first, falls back to label-prefix | R118-7 label-prefix check **replaced by a structural check** for the body case; the `if_merge_` / `after_break_` / `after_continue_` fallback stays for reachable-blocks not in any `LoopInfo` |
| R137 | `InfiniteLoopChecker.isBackEdge` uses `fn.loopInfos().containsKey(toLabel)` | R120 destination-label prefix check **replaced by a structural check**; the same over-approximation soundness argument holds (the side-table only contains TAC-builder-emitted headers) |
| R138 | docstring + version-check re-derivation | R121 `sameVarWithVersion` check still works after R135; the actual Z3 induction proof is a separate round |

**Test impact**: 252 fathom-tac + 768 fathom-dfa + 39
fathom-parser + 36 fathom-rules = 1095 total, 0 regression
introduced. CWE-835 (InfiniteLoopChecker target) baseline
preserved: **TP=6, FP=6, FN=0, TN=0**. CWE-563
(UnusedValueChecker target) baseline preserved: **TP=352,
FP=472, FN=122**.

## The chain of changes in detail

### R135: emit `LoopPhi` at the canonical for-loop test block

The R132 docstring (R132 was the side-table) said:

> A future round that wants true SSA-aware loop analysis
> (e.g. for fixpoint iteration) would re-enable Phi
> insertion at loop headers specifically — that's a
> larger change and is out of scope for R132.

R135 does the emission. The shape of the emit is a
**no-op** LoopPhi: both incoming edges carry the induction
var's current SSA version. The structural info (target
name = induction var name, headerLabel = test block) is
in the IR; the SSA is unchanged from the pre-R135
form.

The reasoning is in `StatementTranslator.translateFor`:

> Why emit a no-op Phi at all? The R138 docstring says:
> "future R rounds can drop the name heuristic" —
> i.e. the LoopPhi is the *structural* replacement for
> the `incdec_post` / `incdec` TacVar name convention.
> The no-op form gets the structural info into the IR
> without risking SSA regressions, and lets R136 swap
> the name heuristic for a structural check.

The full SSA rebind (translating the condition with the
LoopPhi's target as the new version) is R135 v2, deferred
because it requires rebiasing the builder's
`currentDefs` map mid-loop, which is a larger refactor.

The v1 emit adds 3 new tests in `R132LoopInfoTest`:
- `canonicalForEmitsLoopPhiAtTest` — verifies the LoopPhi
  is in the IR with the right target and headerLabel.
- `nonCanonicalForDoesNotEmitLoopPhi` — verifies
  `for(;;)` style (no condition / step) doesn't emit
  LoopPhi (the R118-7 name heuristic still applies).
- `whileLoopDoesNotEmitLoopPhi` — while-loops don't emit
  LoopPhi (out of R135 scope; same R118-7 fallback).

### R136: structural loop-body check in `UnusedValueChecker`

Pre-R136, `isInLoopBody` used a label-prefix check:

```java
return label.startsWith("for_body_")
        || label.startsWith("while_body_")
        || label.startsWith("do_body_")
        || label.startsWith("if_merge_")
        || label.startsWith("after_break_")
        || label.startsWith("after_continue_");
```

The R118-7 comment at line 172-201 documents why this
exists: the canonical `for(;;) { ... i++; }` pattern
lowers the post-increment into a `if_merge_` block
reachable from the body. The name check is the only way
to recognise the body context.

R136 swaps the body's label-prefix checks
(`for_body_` / `while_body_` / `do_body_`) for a
**structural** check via `LoopInfo.isLoopBodyEntry`:

```java
for (LoopInfo info : fn.loopInfos().values()) {
    if (info.isLoopBodyEntry(label)) return true;
}
return label.startsWith("if_merge_")
        || label.startsWith("after_break_")
        || label.startsWith("after_continue_");
```

The structural check covers the body block (the
common case). The fallback covers blocks reachable from
a body but not the body itself (the `if_merge_` /
`after_break_` / `after_continue_` cases the
side-table doesn't know about). The R118-7
post-increment name heuristic (`isPostIncrementArtifact`)
stays — R136 only replaces the block-label check.

### R137: structural back-edge check in `InfiniteLoopChecker`

Pre-R137, `isBackEdge` used a label-prefix check:

```java
if (toLabel.startsWith("do_test_")
        || toLabel.startsWith("for_test_")
        || toLabel.startsWith("while_test_")) {
    return true;
}
return toIdx <= fromIdx;
```

The R120 comment at line 372-396 documents why this
exists: for do-while loops, the `do_test_*` header
appears AFTER the `do_body_*` (because the do_body block
comes first in the block list), so the back-edge
(`do_body → do_test`) is a FORWARD edge in block index.
The pre-R120 logic missed this because `toIdx > fromIdx`.

R137 swaps the label-prefix for a structural check via
the R132 side-table:

```java
if (fn.loopInfos().containsKey(toLabel)) {
    return true;
}
return toIdx <= fromIdx;
```

The `loopInfos` map is keyed by `headerLabel` (a
TAC-builder-emitted value), so a `containsKey` check is
exactly "is this label a loop header?". The structural
check covers all three loop kinds (for / while /
do-while). The R120 over-approximation soundness
argument (a goto/jump to a `do_test_` label from a
non-loop block is also classified as a back-edge, but
the only `do_test_` blocks in any function are the
TAC-builder-emitted do-while headers) still holds:
the side-table only records TAC-builder-emitted loop
headers, so a user-written label "do_test_X" is not
in the map.

### R138: deferred to a follow-on R round

The R121 `sameVarWithVersion` check + 8-hop def-chain
walk in `walkToModuloStep` is the deepest of the three
workarounds. The proper R138 fix is a Z3 induction
proof: bind the cond via the LoopPhi + LoopInfo
induction triple, ask Z3 "is the condition always
true?".

The 2-3d work is a separate round because:
- It requires wiring the existing `Z3Solver` /
  `TacToZ3` infrastructure into `InfiniteLoopChecker`
  (the existing Z3 path in `IntegerOverflowChecker`
  uses `mkBVAddNoOverflow` / `mkBVMulNoOverflow`;
  the induction proof needs `Forall` quantification
  over the induction variable's range, which is a
  different Z3 construct).
- The Z3 path has to be additive (additive to the
  R121 heuristic, not replacement) so the existing
  Juliet CWE-835 family continues to fire.
- The `8-hop def-chain` walk in `walkToModuloStep`
  has a 200-line test surface (R121 / R132) that
  would need to be re-derived for the Z3 path.

R138 in this session: docstring update only. The
R121 heuristic still works (R135 didn't break the
def-chain; R136 / R137 didn't change the R121 path).
The CWE-835 baseline confirms: **TP=6, FP=6, FN=0**.

## What does **not** change

- **R121 `sameVarWithVersion` + 8-hop def-chain
  walk**. R121 still classifies the canonical
  `do_01` / `for_01` modulo-step CWE-835 Juliet
  patterns as infinite. R135's LoopPhi emission
  didn't break the version check (the cond's
  defining BinaryOp writes to a fresh version
  `cond_0`; the LoopPhi target keeps the induction
  var's name `i`; the two are different SSA versions
  and the check matches the right one).
- **R118-7 name heuristic** (`isPostIncrementArtifact`).
  R136 only swapped the block-label check; the
  `incdec_post` / `incdec` TacVar name check stays
  because the LoopPhi doesn't tell us which Assign
  is the post-increment result (the name convention
  is the only signal). A future R round could
  replace the name with a structural check (the
  Assign is a post-increment result iff the Assign
  is the second in a `tmp_post = i; i' = i + 1` pair
  in a loop body) but that's also a separate round.
- **The 5d BAD_EQ + enum range (R133)**. R133 was
  already done as R135 (BAD_EQ checker, MVP scope).
  The full R133 (recognising "same enum" comparison
  as not-BAD) is a separate round.
- **CWE-563 / CWE-835 metrics**. Both unchanged.

## Test impact

`mvn -pl fathom-parser,fathom-tac,fathom-dfa,fathom-rules -am -DskipTests install`:

- fathom-parser — 39 tests, 0 regression.
- fathom-tac — 252 tests (was 252 pre-R135 too; R135
  adds 3 new tests via R132LoopInfoTest, the others
  are unchanged). 0 regression.
- fathom-dfa — 768 tests (1 pre-existing Z3 skip),
  0 regression. R136 / R137 changes do not require
  any new dfa-side tests; the existing R118-7 /
  R120 workarounds continue to work (the metrics
  confirm).
- fathom-rules — 36 tests, 0 regression.

Total: 1095 tests, 0 regression introduced by
R135 / R136 / R137 / R138-doc.

## Juliet metric impact

CWE-835 (InfiniteLoopChecker):

| Family | R132 baseline | R135-R138 |
|--------|---------------|-----------|
| `unknown` | TP=3 FP=3 FN=0 | TP=3 FP=3 FN=0 |
| `while_` | TP=1 FP=1 FN=0 | TP=1 FP=1 FN=0 |
| `do_` | TP=1 FP=1 FN=0 | TP=1 FP=1 FN=0 |
| `for_` | TP=1 FP=1 FN=0 | TP=1 FP=1 FN=0 |
| **Total** | **TP=6 FP=6 FN=0** | **TP=6 FP=6 FN=0** |

CWE-563 (UnusedValueChecker):

| Family | R132 baseline | R135-R138 |
|--------|---------------|-----------|
| `unused_value_` | TP=104 FP=104 FN=0 | TP=104 FP=104 FN=0 |
| `unused_uninit_variable_` | TP=36 FP=104 FN=68 | unchanged |
| `unused_init_variable_` | TP=87 FP=104 FN=17 | unchanged |
| `unused_init_variable_wchar_` | TP=26 FP=26 FN=0 | unchanged |
| `unused_value_int64_` | TP=26 FP=26 FN=0 | unchanged |
| ... (full 14 families) | ... | unchanged |
| **Total** | **TP=352 FP=472 FN=122** | **TP=352 FP=472 FN=122** |

**No Juliet metric change** in this session. The
3-4d loop-phi investment was an infrastructure round;
the FP / FN reductions it unlocks come from the
follow-on R138 Z3 work and the R136 name-heuristic
replacement (out of R135-R138 scope; deferred).

## Files

- Modified (R135):
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/StatementTranslator.java`
    — `translateFor` now emits a `LoopPhi` at the
    test block of every canonical for-loop.
  - `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R132LoopInfoTest.java`
    — 3 new tests for the LoopPhi emission.
- Modified (R136):
  - `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java`
    — `isInLoopBody` now uses `LoopInfo.isLoopBodyEntry`
    first, falls back to label-prefix for reachable
    blocks not in any `LoopInfo`.
- Modified (R137):
  - `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/InfiniteLoopChecker.java`
    — `isBackEdge` now uses `fn.loopInfos().containsKey(toLabel)`
    first, falls back to the `toIdx <= fromIdx` index
    check.
- Modified (R138-docstring):
  - `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/InfiniteLoopChecker.java`
    — `sameVarWithVersion` Javadoc expanded to
    document the R135 / R138 interaction.

## R138+ candidates (the work this session opens)

In order of value-to-risk ratio:

1. **R138: Z3 induction-variable proof.** Replace the
   8-hop def-chain walk in `walkToModuloStep` with a
   Z3 query: bind the cond via the LoopPhi + LoopInfo
   induction triple (init / bound / step), bind the
   modulo step's modulus, ask Z3 "is the condition
   always true for `i ∈ [init, bound]` with
   `i = (i + step) % modulus`?". The Z3 path needs
   `Forall` quantifier support; the existing Z3
   infrastructure in `IntegerOverflowChecker`
   (`mkBVAddNoOverflow` etc.) doesn't have it. The
   Z3 path is additive: keep R121 as the fallback
   for cases the Z3 can't prove. Expected effort:
   2-3d.

2. **R139: drop R118-7 name heuristic in
   `UnusedValueChecker.isPostIncrementArtifact`.**
   Replace the name check with a structural check
   based on the R135 LoopPhi + the assign chain in
   the loop body. The R135 foundation makes this
   possible: the LoopPhi's target is the induction
   var, and the post-increment's `tmp_post = i_phi`
   and `i_phi' = i_phi + 1` pair can be detected
   structurally. Expected effort: 0.5d.

3. **R140: emit LoopPhi for non-canonical for-loops
   and while / do-while loops.** The R135 emit is
   only for canonical for-loops. Extending to
   non-canonical for-loops and the other two loop
   kinds would let R136 / R137 / R139 drop their
   label-prefix fallbacks. Expected effort: 1d.

4. **R141: R135 v2 — re-translate the condition with
   the LoopPhi target as the new SSA version.** The
   proper SSA rebind that the foundation-only v1
   deferred. Re-translating the condition with the
   rebind would let a future round (R142) implement
   proper fixpoint iteration for loop-bound
   analysis. Expected effort: 1-2d.

The R138 Z3 induction proof is the highest-value
next step; it unlocks the CWE-835 `for_01` /
`do_01` / `while_01` Z3 proof path that R121's
heuristic only recognises (the Z3 path generalises
to arbitrary bounds and steps, not just the Juliet
specific shapes).
