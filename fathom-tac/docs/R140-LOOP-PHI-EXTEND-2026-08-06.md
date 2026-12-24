# R140 — LoopPhi Emission: While / Do-While / Non-Canonical For

**Date**: 2026-08-06
**Scope**: `StatementTranslator` (TAC builder) +
`TacBuilderContext` (one new public accessor) +
`R132LoopInfoTest` (3 new tests + 1 rewrite)
**Impact**: Closes the "TAC loop-phi 节点 (3-4d)" investment
that was supposed to eliminate the R118-7 / R120 / R121
workarounds. R140 is the last piece: with the `while` /
`do-while` / non-canonical-for paths also emitting `LoopPhi`,
the structural signal is now complete for every loop shape
the C/C++ frontend can lower.

## TL;DR

| Round | What | Impact |
|-------|------|--------|
| R134+ | `LoopPhi` compile fix + `LoopInfo.isLoopBodyEntry` | Foundation (prerequisite for R135 / R136) |
| R135 | `translateFor` (canonical) emits `LoopPhi` | Structural marker for canonical for |
| R136 / R137 | `UnusedValueChecker` + `InfiniteLoopChecker` use `LoopInfo` / `LoopPhi` | R118-7 / R120 workarounds replaced by structural checks |
| **R140** | **`translateFor` (non-canonical) + `translateWhile` + `translateDo` emit `LoopPhi`** | **Structural marker for every loop shape** |
| R138 | docstring + version-check re-derivation | R121 sameVarWithVersion check still works; proper Z3 induction proof is a separate round |

**Test impact**: 258 fathom-tac + 768 fathom-dfa + 39
fathom-parser + 36 fathom-rules = 1101 total, 0 regression
introduced. CWE-835 (InfiniteLoopChecker target) baseline
preserved: **TP=6, FP=6, FN=0, TN=0**. CWE-563
(UnusedValueChecker target) baseline preserved: **TP=352,
FP=472, FN=122**.

## The R140 changes in detail

### 1. `TacBuilderContext.currentDef(String)` — public accessor

`currentDefs` is the function-scoped cumulative SSA-def
map (R37). The R132 / R135 / R140 emission code needs to
look up "what's the var's current SSA version right now?"
when emitting a `LoopPhi` for a non-canonical-for / while /
do-while path. R132 / R135 worked around this by going
through the canonical path (the `detectCanonicalFor` helper
returns the `init` TacVar directly), but the non-canonical
fallback has to use the AST-detected name and look up the
current def — there's no other way to get the version.

The new accessor is a thin shim over the existing
`private final Map<String, TacOperand.TacVar> currentDefs`
field. The map already exists; the public read is new.

```java
public TacOperand.TacVar currentDef(String name) {
    if (name == null) return null;
    return currentDefs.get(name);
}
```

This is the first piece of `currentDefs` exposed outside
the package. It's read-only by design (no setter); the
mutator path is `freshVersion`, which already updates
`currentDefs` internally.

### 2. `StatementTranslator.leftmostIdExpression(IASTExpression)` — AST walker

The non-canonical-for / while / do-while paths can't use
`detectCanonicalFor` (no init / step slots, or step that's
not a simple `+=`). They have to find the induction var
from the condition's AST alone.

`leftmostIdExpression` walks the condition AST depth-first
/ left-to-right, returning the first `IASTIdExpression` it
finds. The walk handles `IASTBinaryExpression` (recurse on
op1, then op2), `IASTUnaryExpression` (recurse on
operand), and `IASTConditionalExpression` (recurse on the
condition, then the positive result). Other AST shapes
(function calls, literals, casts, etc.) return `null`, which
triggers the no-emit path.

For `while (i < 5)` we get `i`; for `while (5 < i)` we get
`i` (the right side is the natural induction var); for
`while (foo())` we get `null`; for `while (1)` we get
`null`. Conservative: if there's no clear ID, we don't
emit a `LoopPhi` and fall through to the R118-7 / R120
const-truthy path.

### 3. `translateFor` non-canonical path (was already in R135 partial)

The non-canonical path was already partially added during
the R135 commit. R140 fixes the `ctx.currentDef` reference
that was missing in the prior round (the accessor didn't
exist yet — see point 1 above) and confirms the
non-canonical-for test (`for (int i = 0; i < 10; )`) does
emit a `LoopPhi` at the test block.

For the non-canonical for, the back-edge incoming is
`bodyLabel` (no separate step block, so the back-edge
comes from the body itself, same as `while`). The
preLabel is the block before the `Goto(testLabel)`, same
as canonical for.

### 4. `translateWhile` — emits `LoopPhi` for ID-bearing conditions

Before R140, `translateWhile` did not emit a `LoopPhi`
(verified by the R135 `whileLoopDoesNotEmitLoopPhi` test).
R140 changes this:

```java
if (preTestLabel != null && wh.getCondition() != null) {
    IASTIdExpression id = leftmostIdExpression(wh.getCondition());
    if (id != null && id.getName() != null) {
        String varName = id.getName().toString();
        TacOperand.TacVar indVar = ctx.currentDef(varName);
        if (indVar != null) {
            emitLoopPhi(indVar, testLabel, preTestLabel, bodyLabel);
        }
    }
}
```

The back-edge incoming is `bodyLabel` (while's back-edge
goes from body → test, no separate step block). The
preLabel is the block before the `Goto(testLabel)`, same
as canonical for.

The look-up happens **before** the condition is
translated, so the var's current SSA version is the
pre-loop version (e.g. `i_0` for `int i = 0; while (i < 5)
{ ... }`). Translating the condition after the emit does
not change the version because the condition only reads
the var.

### 5. `translateDo` — emits `LoopPhi` for ID-bearing conditions

`translateDo` previously did not emit a `LoopPhi` AND did
not have a `LoopInfo` entry (R132 gap). R140 fixes both:

```java
IASTIdExpression id = leftmostIdExpression(ds.getCondition());
if (id != null && id.getName() != null) {
    String varName = id.getName().toString();
    TacOperand.TacVar indVar = ctx.currentDef(varName);
    if (indVar != null) {
        emitLoopPhi(indVar, testLabel, bodyLabel, bodyLabel);
    }
}
```

For do-while, **both** incoming edges are `bodyLabel`. The
do-while test block has only ONE CFG predecessor (the
back-edge from the body) — the pre-loop entry goes to the
body, not the test. Using `bodyLabel` for both sides of
the no-op Phi keeps the structural shape consistent with
the for / while siblings (which have distinct
preLabel / backLabel) but for the do-while case both happen
to coincide.

The look-up happens **after** the body is translated, so
the var's current SSA version is the post-body version
(e.g. `i_1` for `int i = 0; do { i++; } while (i < 5);`).
This is the natural "value of the var for the FIRST
condition check" — the LoopPhi target marks exactly that.

The `LoopInfo` entry is also added at the end of
`translateDo`, with the same shape as the while-loop
`LoopInfo` (stepLabel == headerLabel == testLabel, since
the `continue` target is the test block).

### 6. `leftmostTacVar(TacOperand)` — removed

The earlier R140 draft had a `leftmostTacVar(TacOperand)`
helper that walked the **TacOperand** tree (one level
deep — if `cond` is itself a `TacVar`, return it). This
was wrong: for `while (i < 5)`, `cond` is a `BinaryOp`,
not a `TacVar`, so `leftmostTacVar` returned `null` and
the LoopPhi was never emitted. R140 removes the helper in
favour of the AST-based `leftmostIdExpression` walk (point
2), which handles the typical case correctly.

## The R140 tests

Three new tests in `R132LoopInfoTest` cover the new
behavior, and the existing R135 `whileLoopDoesNotEmitLoopPhi`
test is rewritten to `whileLoopEmitsLoopPhi`:

| Test | What it asserts |
|------|-----------------|
| `whileLoopEmitsLoopPhi` | `while (i < 5) { i = i + 1; }` emits a `LoopPhi` with target `i`, headerLabel `while_test_*`, two incoming edges |
| `doWhileLoopEmitsLoopPhi` | `do { i = i + 1; } while (i < 5);` emits a `LoopPhi` with target `i`, headerLabel `do_test_*` |
| `whileLoopWithConstConditionDoesNotEmitLoopPhi` | `while (1) { ... }` does **not** emit a `LoopPhi` (no ID in condition); the R118-7 const-truthy path still applies |
| `nonCanonicalForWithConditionEmitsLoopPhi` | `for (int i = 0; i < 10; ) { i = i + 1; }` (no step) emits a `LoopPhi` with target `i`, headerLabel `for_test_*` |

The `whileLoopDoesNotEmitLoopPhi` test from R135 is
removed; the new `whileLoopEmitsLoopPhi` test replaces it.

## Why this matters for the R130+ "TAC loop-phi 节点" plan

The R130+ plan called for "TAC loop-phi 节点 (3-4d)" — the
idea was that once `LoopPhi` is the canonical IR signal
for "this is a loop header", the R118-7 / R120 / R121
workarounds (label-prefix name heuristics) could be
dropped in favor of structural checks.

R134+ → R135 → R136 → R137 → **R140** is the complete
chain:

- **R134+** (foundation): the `LoopPhi` instruction type
  was broken in the codebase (a `List<Incoming>` instead of
  `List<Phi.Incoming>`) — no consumer could even reference
  it. Fixed.
- **R135** (canonical for): the obvious high-value case
  (canonical for-loops are the most common loop shape in
  benchmark C code) emits a `LoopPhi`.
- **R136** (consumer swap): `UnusedValueChecker.isInLoopBody`
  now uses `LoopInfo.isLoopBodyEntry` first, replacing the
  R118-7 label-prefix check.
- **R137** (consumer swap): `InfiniteLoopChecker.isBackEdge`
  now uses `fn.loopInfos().containsKey(toLabel)`, replacing
  the R120 destination-label prefix check.
- **R138** (partial): the R121 sameVarWithVersion
  modulo-step check still works because the LoopPhi target
  is the pre-Phi SSA version; the docstring is updated.
  The proper Z3 induction proof (replacing the 8-hop
  def-chain walk) is deferred to a separate 2-3d round.
- **R140** (the missing shape coverage): while / do-while /
  non-canonical-for all also emit `LoopPhi`, so the
  R136 / R137 consumers cover every loop shape the
  C/C++ frontend can lower.

## Pitfalls / notes for future R rounds

1. **R141 (proper rebind, deferred)**: R135 + R140 still
   emit a no-op `LoopPhi` — both incoming edges carry the
   same SSA version. The condition is translated AFTER
   the LoopPhi is emitted, so the condition uses the
   pre-LoopPhi version. A future round (R141) could
   re-translate the condition with the LoopPhi's target
   as the new version, enabling proper SSA fixpoint
   iteration (e.g. for loop-bound analysers). This
   requires rebiasing `currentDefs` mid-loop, which is a
   larger refactor.

2. **R139 (drop R118-7 name heuristic, enabled by R140)**:
   `UnusedValueChecker` still has the R118-7 name
   heuristic as a fallback for blocks reachable from
   body but not body itself (`if_merge_`,
   `after_break_`, `after_continue_`). R140 enables
   dropping this fallback for the body case (the
   `LoopPhi` at the test block is now a stronger
   signal), but a future round (R139) is still needed
   to audit the fallback cases.

3. **`ctx.currentDef` is now public**: this is a
   first-time public exposure of `currentDefs`. Future
   code should prefer this accessor over reflection /
   copying the map. R141 (proper rebind) will need
   a write-path or a `rebias(name, newVersion)` method
   on the same accessor pattern.

4. **Do-while preLabel = bodyLabel**: this is a quirk
   of do-while's CFG. Consumers walking the LoopPhi's
   incoming list will see the same label twice. Downstream
   code should not assume the two labels are distinct
   (a small generalization: for any do-while Phi, the
   "pre" edge is the body's exit, which is also the
   "back" edge). R141 + R139 should NOT change this
   convention.

5. **Const-truthy fallback (e.g. `while (1)`) still
   applies**: R140 only emits a `LoopPhi` when the
   condition has a leftmost ID. Degenerate conditions
   like `while (1)`, `while (foo())`, `while (a && b)`
   (where `a` is a function call) don't emit — and
   shouldn't, because the structural signal (the var
   being re-bound) doesn't exist. The R118-7 / R120
   const-truthy path covers those.

6. **Test counts**: 252 → 258 in fathom-tac. The +6 is
   from R140 (3 new tests + 1 rewritten + 2 net new
   from the test rebalance). Other modules unchanged.

## Files changed in R140

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java`
  — added `public TacOperand.TacVar currentDef(String)`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/StatementTranslator.java`
  — `translateWhile` AST-based LoopPhi emit, `translateDo`
  AST-based LoopPhi emit + `LoopInfo` entry, `leftmostIdExpression`
  helper, removed `leftmostTacVar` (dead code)
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R132LoopInfoTest.java`
  — `whileLoopDoesNotEmitLoopPhi` → `whileLoopEmitsLoopPhi`,
  +3 new tests (`doWhileLoopEmitsLoopPhi`,
  `whileLoopWithConstConditionDoesNotEmitLoopPhi`,
  `nonCanonicalForWithConditionEmitsLoopPhi`)
