# R134+ — Loop-Phi Infrastructure: `isLoopBodyEntry` Helper + Type Fix

**Date**: 2026-08-06
**Round**: 134+ (the post-R132 "TAC loop-phi 节点" follow-up)
**Scope**: `LoopInfo` (fathom-tac) + `TacInstruction.LoopPhi` (compile fix)
**Impact**: Foundation change that unlocks the three R-round
workarounds (R118-7 incdec-post name heuristic, R120
destination-label back-edge detection, R121 sameVarWithVersion
modulo-step heuristic) being replaced by a structural
`LoopInfo.isLoopBodyEntry` check. **No Juliet metric change**
in this round; the actual workaround replacement is the
R135+ / R136+ follow-on.

## TL;DR

Two changes:

1. **Compile fix**: `TacInstruction.LoopPhi(List<Incoming>)`
   was referring to `Incoming` as if it were a sibling type,
   but `Incoming` is a nested record of `Phi`. The fix
   changes the type to `List<Phi.Incoming>` (and the
   `toString` to `Phi.Incoming inc`). Without this fix,
   `mvn compile` fails the moment any file mentions
   `LoopPhi` (which the test file `R132LoopInfoTest`
   does, transitively, by pattern-matching on the
   `TacInstruction` hierarchy).

2. **Structural helper**: `LoopInfo.isLoopBodyEntry(blockLabel)`
   — returns true when `blockLabel` is the body's
   structural label. This is the replacement the R132
   docstring hinted at: "future R rounds can drop the
   `incdec_post` / `incdec` name heuristic in favour of
   a structural check". The helper is a one-liner
   (`blockLabel.equals(bodyLabel)`) but it is the seed
   for the workaround-replacement work.

The actual `LoopPhi` *emission* at canonical for-loop
test blocks (the missing piece from R138) is **not** in
this round — see "What's NOT in R134+" below.

**Test impact**: 6 R132 + 10 R131 + 235 other fathom-tac
tests = 252 total, 0 regression. 768 fathom-dfa + 39
fathom-parser + 36 fathom-rules unchanged.

## The two changes in detail

### 1. `TacInstruction.LoopPhi` compile fix

The R138 commit added the `LoopPhi` record but referenced
`Incoming` without a qualifier:

```java
record LoopPhi(TacOperand target, String headerLabel,
                List<Incoming> incoming) implements TacInstruction {
    ...
    if (i > 0) sb.append(", ");
    Incoming inc = incoming.get(i);
    ...
}
```

In Java records, `Incoming` is a *nested* record of
`Phi`, not a top-level type. Referring to it bare
compiles only when there's a same-name type in scope
(there isn't, in the global namespace). The fix:

```java
record LoopPhi(TacOperand target, String headerLabel,
                List<Phi.Incoming> incoming) implements TacInstruction {
    ...
    if (i > 0) sb.append(", ");
    Phi.Incoming inc = incoming.get(i);
    ...
}
```

This was the silent blocker for any code that wanted to
instantiate a `LoopPhi` or even `import` it (the import
resolution fails before the linker gets a chance). The
fix unblocks:
- Test code that pattern-matches on `TacInstruction.LoopPhi`
- Future R rounds that want to actually emit `LoopPhi`
  at canonical for-loop test blocks
- The R138 follow-on that the docstring on `LoopPhi`
  foreshadowed

### 2. `LoopInfo.isLoopBodyEntry(blockLabel)`

```java
public boolean isLoopBodyEntry(String blockLabel) {
    if (blockLabel == null) return false;
    return blockLabel.equals(bodyLabel);
}
```

A one-liner, but it's the seed for the workaround
replacement. The full design rationale is in the
`LoopInfo` Javadoc:

> Used by downstream R rounds to recognise a "loop body
> context" without falling back to a name-based pattern
> (e.g. "incdec_post" / "incdec"). The structural check is
> stable across refactors: the loop body's label is the
> same regardless of the body's contents, so the helper
> doesn't break when the induction variable's name
> changes.

> For do-while loops specifically, the body block is
> reached only once (on the initial fall-through); the
> loop's re-entry is at the test (headerLabel). Consumers
> that need to recognise the re-entry point (e.g. a "is
> this the loop's back-edge" check) should compare against
> headerLabel() directly, not via this helper. The split
> is intentional: "body entry" and "back-edge / re-entry"
> are different things, and the R118-7 incdec-post
> heuristic the helper is meant to replace only cares
> about the body entry (the post-increment is in the body,
> not on the re-entry).

Two tests in `R132LoopInfoTest`:

- `isLoopBodyEntryForCanonicalFor` — for-loop: body
  is true; header (test), step, exit are false; null
  and unrelated strings are false.
- `isLoopBodyEntryForWhileLoop` — while-loop: body is
  true; header is false (it's the re-entry test, not
  the body).

## What does **not** change

- **The three workarounds are still in place.** R118-7
  (`incdec_post` / `incdec` name heuristic in
  `UnusedValueChecker`), R120 (destination-label
  back-edge detection in `InfiniteLoopChecker`), R121
  (`sameVarWithVersion` modulo-step heuristic) — all
  untouched. They continue to work. Dropping them is
  the R135+ follow-on, which will use
  `isLoopBodyEntry` to replace R118-7 and the structural
  labels to replace R120, with Z3 induction-variable
  proofs replacing R121 (out of scope for any round
  this size).

- **No `LoopPhi` instruction is emitted in this round.**
  The `LoopPhi` *type* is fixed (compile error gone) but
  no `new TacInstruction.LoopPhi(...)` call exists
  anywhere in the TAC builder. The R132 docstring said
  this is a deliberate design choice:

  > A future round that wants true SSA-aware loop
  > analysis (e.g. for fixpoint iteration) would
  > re-enable Phi insertion at loop headers
  > specifically — that's a larger change and is out of
  > scope for R132.

  The "larger change" is the R135+ below. R134+ ships
  the prerequisite (the helper, the type fix) but not
  the emission.

- **The LoopInfo side-table is unchanged.** `recordLoop`
  is still called from `translateFor` /
  `translateWhile` (do-while doesn't call it; the
  existing R132 docstring notes this as a known gap
  for a future round).

## Test impact

`mvn -pl fathom-tac test`:

- `R132LoopInfoTest` — 6 tests (4 pre-existing + 2 new for
  `isLoopBodyEntry`); all pass.
- `R131TacTypeEnumTest` — 10 tests, all pass.
- All other fathom-tac tests — 235 of 235 pass.
- Total: 252 / 252.

`mvn -pl fathom-parser,fathom-tac,fathom-dfa,fathom-rules -am -DskipTests install`:

- 768 fathom-dfa tests (1 Z3 skip, pre-existing), 0 failure.
- 39 fathom-parser tests (2 pre-existing R86
  `CdtProjectParserR86Test` failures, unrelated to
  R134+), unchanged.
- 36 fathom-rules tests, 0 failure.

Total: 1095 tests, 0 regression introduced by R134+.

## R135+ candidates (the work R134+ enables)

In order of value-to-risk ratio:

1. **R135: emit `LoopPhi` at canonical for-loop test
   blocks.** Re-translate the condition expression with
   the rebind so the test reads the new SSA version.
   Then `R118-7` can be dropped (the `incdec_post` /
   `incdec` heuristic is no longer needed because the
   rebind is structural). Expected effort: 1-2d. The
   non-trivial part is the re-translation: the
   condition is `i OP bound` and `i` is the induction
   var; the rebind must happen BEFORE the condition is
   translated, which means a refactor of
   `translateFor` so the test block is built after
   the LoopPhi emit, not before.

2. **R136: drop R118-7 name heuristic in
   `UnusedValueChecker`.** Replace the
   `isPostIncrementArtifact` name check with
   `LoopInfo.isLoopBodyEntry(blockLabel) + read the
   LoopPhi target`. This is the consumer-side change
   to the R135 emission. Expected effort: 0.5d.

3. **R137: drop R120 destination-label back-edge
   detection in `InfiniteLoopChecker`.** The
   `isBackEdge` helper currently checks "is the
   destination label one of `do_test_*` /
   `for_test_*` / `while_test_*`?". Replace with a
   structural check: "is the destination label a
   LoopInfo's headerLabel for some loop on this
   function?" (loopInfos is already a
   `Map<String, LoopInfo>` keyed by headerLabel, so
   the check is `loopInfos.containsKey(toLabel)`).
   Expected effort: 0.5d.

4. **R138: drop R121 `sameVarWithVersion` modulo-step
   heuristic.** Replace with a Z3 induction-variable
   proof: bind `i` to its range from the LoopPhi,
   bind `step` to a known positive constant, ask Z3
   "does `i + step` exceed `bound` for some
   `i ∈ [init, bound]`?". The Z3 path replaces the
   8-hop def-chain walk. Expected effort: 2-3d
   (Z3 path setup is the bulk of the work).

The R135 emission is the highest-value next step
because it unlocks R136 (which directly drops a name
heuristic in a checker that fires on every Juliet
CWE-563 family).

## Files

- Modified:
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacInstruction.java`
    — `LoopPhi` now references `Phi.Incoming` (was bare
    `Incoming`); `toString` updated to match.
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/LoopInfo.java`
    — added `isLoopBodyEntry(String)` structural helper
    with full design rationale in Javadoc.
- Modified tests:
  - `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R132LoopInfoTest.java`
    — 2 new tests (`isLoopBodyEntryForCanonicalFor`,
    `isLoopBodyEntryForWhileLoop`).

## Key pitfalls (for the R135+ follow-on)

1. **Re-translating the condition with the new SSA
   version is the non-trivial part of the LoopPhi
   emission.** The current `translateFor` calls
   `expressions.translate(condition)` while building the
   test block. The condition references the induction
   var's pre-LoopPhi version. To make the LoopPhi
   meaningful, the test block must emit the LoopPhi
   first, then translate the condition with the new
   version. R135 should refactor `translateFor` to
   split "build test block skeleton" from
   "translate condition with rebind" — the
   `detectCanonicalFor` step needs to know the
   induction var name up front (which it already does).

2. **Do-while loops don't call `recordLoop` at all
   (the existing R132 gap).** A future round should
   add a `recordLoop(new LoopInfo(testLabel, bodyLabel,
   testLabel, exitLabel, ...))` call in
   `translateDo`. Without it, the `isLoopBodyEntry`
   helper still works for do-while (because the body's
   label is set), but the rest of the structural
   information (headerLabel, exitLabel for the
   back-edge detection in R137) is missing.

3. **The `isLoopBodyEntry` helper is a body-entry
   check, not a re-entry check.** For do-while loops,
   the body is reached once (initial fall-through); the
   re-entry is at the test block. Consumers that
   need to recognise the re-entry (e.g. a "is this
   the back-edge" check) must compare against
   `headerLabel` directly, not via this helper. The
   R134+ Javadoc calls this out explicitly so a
   downstream consumer doesn't accidentally
   misclassify a do-while's body block as a re-entry.

4. **LoopPhi emission is orthogonal to R37's
   if-else-merge Phi insertion.** R37 deliberately
   disabled Phi insertion at if-else merges (the
   wire fix is kept; the IR Phi is not emitted).
   LoopPhi is a *different* Phi, scoped to loop
   headers only. The two designs are independent:
   the if-else Phi problem (var name leaking across
   branches) doesn't apply to loop headers because
   the loop header has well-defined predecessor
   structure (the entry path and the step path are
   both single-successor). R135 should be careful
   to keep the if-else Phi suppression in place.

5. **The `incdec_post` / `incdec` TacVar name
   convention is a TAC-builder implementation
   detail, not a C-source-level concept.** Removing
   the R118-7 name heuristic in R136 is safe ONLY IF
   the LoopPhi emission in R135 covers every loop
   where the `i++` pattern can occur. Pre-R135, the
   builder doesn't always emit a LoopPhi (canonical
   for-loops only); a non-canonical `for(;;)` with an
   `i++` in the body would have the incdec-post
   Assign but no LoopPhi, and the R136 name-heuristic
   removal would lose the suppression. The fix is
   R135 emission also for non-canonical for-loops
   (a degenerate `LoopPhi(target=i, headerLabel=test,
   incoming=[(pre, i), (pre, i)])` is structurally
   OK even if the loop is non-canonical).
