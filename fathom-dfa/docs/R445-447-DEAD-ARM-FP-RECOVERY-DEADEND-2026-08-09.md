# R445-R447 dead-arm FP recovery attempts (2026-08-09) — DEAD END

**Status**: 3 attempts, all reverted. R442 baseline preserved.
**Builds on**: R442 (cross-block call check, +370 TP CWE-190 / +114 TP CWE-191 / +319 FP CWE-190 / +59 FP CWE-191)

## The R442 +319 FP problem

R442's BFS walk in `noCallBetweenDefAndUse` returns false ("call between
def and use") the moment it sees a Call/Invoke in any predecessor block
of the BinaryOp's block. This catches the BAD cases where `fscanf(&data)`
sits in a different block from the BinaryOp — the desired behavior.

But it also catches Calls in unrelated paths. The classic GOOD pattern:
```c
if(staticReturnsFalse()) {
    printLine("Benign, fixed string");   // pure Call in dead arm
} else {
    data = 2;                             // const-def in live arm
}
if(staticReturnsTrue()) {
    data + 1;                             // BinaryOp in live arm
}
```
The BinaryOp's `data_2` is const-2 (R91-2 propagated), but the BFS
walks into `if_merge_3`, finds the `staticReturnsTrue_0()` Call,
returns false, and silently breaks the const-suppress. The GOOD
goodG2B1 (data=2) gets reported as overflow = FP.

This pattern is the source of 319 of the +319 FP. Variants 08, 11, 12,
17, 32, 34, 43, 45, 63, 64, 66, 67, 68 all share it (with different
source/sink/control-flow combinations).

## R445 attempt: dead-arm filter (literal const only)

Mirrored R38/R39's `isReachedOnlyThroughDeadConstBranch` /
`isDeadSideOfConstBranch` into IntegerOverflowChecker. In the BFS
walk, if a pred block is "reached only through dead const-branches",
skip the block-local walk (its Calls are unreachable).

**Result**: 0 metric impact. The actual FP cases (variants 08/11/12/
17/32/...) don't use literal `if(0) { ... }` const-branches. They
use `if(staticReturnsTrue())` (Call), `if(globalReturnsTrueOrFalse())`
(Call), `for(i=0; i<1; i++)` (loop), or pointer aliasing.

**Reverted** as no-op.

## R446 attempt: pure-Call heuristic

Added a `isPureCallR446` helper: a Call with 0 args, or all-TacConst
args, is "pure" (cannot mutate). In the BFS walk, skip pure Calls
instead of returning false.

**v1 result**: BFS no longer found `fscanf(stdin, "%c", &data)` in
the live path because the IR lowerer dropped `&data` to the literal
string `"&data"`, making all 3 args TacConst. fscanf was treated as
pure. Lost BAD TP on variant 12 (and similar).

**v2 attempt**: limit pure-Call skip to dead-arm blocks. But the BAD
fscanf is also in a live block (or a block reachable from a live
block via the merge). The fix is unsound for the BAD case.

**Reverted**.

## R447 attempt: R91-2 const-branch extension

Extended R445's dead-arm filter to recognize R91-2 propagated
int const for TacVar Branch conditions. R102 (cross-function
return-value propagation) had already propagated
`staticReturnsFalse() return 0` to the caller's `call_0` TacVar
(verified via diagnostic test — `call_0 -> INT(0)` was in the
r91Propagated env).

**Result**: 0 metric impact (TP/FP identical to R442). The reason:

For the variant 08 goodG2B1 case, the BinaryOp `data_2 + 1` is
in `if_then_4`. The BFS walks predecessors: `if_then_4 → if_merge_3`.
`if_merge_3` is a merge block reachable from BOTH `if_then_1` (dead
arm of `if(staticReturnsFalse())`) AND `if_else_2` (live arm).
`if_merge_3` is NOT a dead-arm block. The BFS walks its
instructions in reverse, finds the `staticReturnsTrue_0()` Call
(must run to determine which path the merge takes), and returns
false.

The staticReturnsTrue Call IS in the live path (it gates the
second `if`). The R91-2 propagation tells us its return value is
1, but it doesn't tell us the Call is "pure" (doesn't mutate any
state). The TAC IR doesn't carry that info either.

**Reverted**.

## Why this is fundamentally hard

The "+319 FP from R442" requires one of:
1. **Better IR** — preserve `&var` in call args as a real pointer
   (not a literal string). This is a TAC-builder change, multi-day.
2. **Function summary** — analyze callee body, determine if it
   mutates any reachable variable, propagate that to caller. This
   is a new "may-mutate" analysis, multi-day.
3. **Hardcoded pure-function list** — recognize `printLine`,
   `printHexCharLine`, etc. as pure. Case-specific, against the
   "no hardcode" rule.
4. **Skip the merge-block Calls** — the BFS shouldn't count Calls
   in merge blocks. But merge blocks are essential for many BAD
   cases (e.g., `if(fscanf(...) != EOF) { data + 1 }`).

None of these is a 1-2h fix. The +319 FP stays in R442.

## Code state

- R445 helpers: REVERTED (R442 baseline state)
- R446 helpers: REVERTED (R442 baseline state)
- R447 helpers: REVERTED (R442 baseline state)
- R442 BFS walk: UNCHANGED (TP=3617 FP=2226 P=63.0% R=67.4%)
- CWE-191 baseline: TP=2674 FP=1193 P=68.2% R=65.8% (R442 state)

## Next steps (Cycle 12)

The +319 FP can't be cheaply recovered. Move to higher-ROI
candidates from the R444 cycle 11 list:
- CWE-78 _84 (C++ class ctor/dtor) — 1-2d TAC builder
- CWE-126 R398 proper fix (loop-aware def chain) — 1-2d
- CWE-191 same-width underflow — 1-2d operand threading
- CWE-122 cpp_dest_* (TacBuilder preserve new[] size) — 1-2d
- CWE-190 fscanf variants 15/31 (do-while loop) — R398 partial
- CWE-190 fscanf variants 41/21/44 (cross-TU func-ptr) — R141

## Pitfall (跨项目通用)

- **Branch condition can be a Call result** — `if(staticReturnsTrue())`
  is not a const-branch in IR. R38/R39's `isDeadSideOfConstBranch`
  only handles TacConst conditions. R102's return-value propagation
  gives us the const value in the env but doesn't change the
  Branch terminator's condition. The dead-arm filter is therefore
  useless for any Juliet variant that uses staticReturnsTrue/False
  or globalReturnsTrueOrFalse as the condition (variants 08, 11, 12).
- **R442 BFS is too aggressive** — finds Calls in unrelated paths
  (dead arms, merge blocks). Recovering the +319 FP requires
  either path-sensitive analysis or function-summary "may-mutate"
  analysis, both multi-day. The cheap heuristic (pure-Call skip)
  is unsound because the IR drops `&var` to literal strings.
- **3 dead-end attempts is the right outcome** — better to revert
  and document than to ship code that doesn't help. The R442
  baseline (TP=3617 FP=2226) is preserved.
- **Diagnostic order**: dump the IR (find Call site in live path)
  → check if dead-arm filter applies (it doesn't for variants
  08/11/12) → recognize fundamental IR limitation (address-of
  info lost) → conclude not a 1-2h fix.

## Diagnostic tests added

- `R445Cwe190GoodG2BDeadArmIrDumpTest.java` — IR dump for
  variant 02 goodG2B1 (literal if(0) pattern, R445 candidate)
- `R445bFscanfAdd08GoodG2BIrDumpTest.java` — IR dump for
  variant 08 goodG2B1 (staticReturnsFalse pattern, R447 candidate)
- `R446FscanfMax12BadDiagnosticTest.java` — IR dump for
  variant 12 _bad (R446 v1 regression target)
- `R447FscanfAdd08PropagatedDumpTest.java` — r91Propagated env
  dump for variant 08 goodG2B1 (verifies R102 propagation works)
