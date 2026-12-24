# R38 — Const-Branch Recognition in GuardCollector (Rolled Back)

> **Goal**: Teach `GuardCollector` to recognize
> `if (0) ...` / `if (1) ...` patterns so the SAT
> query excludes the dead-branch path. The Juliet
> CWE-369 goodB2G family uses exactly this template
> (`if (0) { printLine(0); } else { data = 7; }`).

## TL;DR

R38's first attempt (R38) was a no-op because the
collector walked each block's own terminator, but
the const-Branch lives in the *predecessor* (the
function entry's `if 0 goto if_then_1 else goto
if_else_2` lives in `entry`, not in `if_then_1`).
R38b fixed the lookup — `isReachedOnlyThroughDeadConstBranch(pred)` —
but the rule was too aggressive: an `if_then_1`
block whose only predecessor is `entry` (with a
const-false `Branch`) is correctly identified as
"only reachable through a dead const-branch" and
skipped — but the Cwe122 / Cwe680 / Cwe590 sink
walks apparently depend on visiting *both* merge
predecessors (the live one for the bug, the dead
one for the pre-state). R38b caused Cwe122 to
collapse to 0/0/0/0 (-7798 files), Cwe680 the same
collapse, and Cwe590 / Cwe134 / Cwe369 to drop a
slice of TPs. R38c restores the R37.x numbers by
disabling the hook.

## The two attempts

### R38 (no-op)

The first cut placed the check on the
predecessor's own terminator. `if_then_1` ends in a
plain Goto, not a Branch, so the check always
returned `false`. Juliet numbers unchanged from
R37.x.

### R38b (regression)

R38b moved the check up one level: for each
predecessor `pred` of the sink, look at `pred`'s
predecessors and see whether every edge into `pred`
comes from a const-Branch whose dead-side is
`pred`. If yes, skip `pred`. For the canonical
`if (0) ... else { data = 7; }` pattern, this
correctly skipped `if_then_1` — but the SAT query
then lost all the guards `if_then_1`'s body
contained. Juliet Cwe122's test cases rely on
seeing the path through the (live) `if_else_2`
plus the const-def path through `if_then_1`; with
`if_then_1` removed from the path set the
DivideByZeroChecker / OutOfBoundsChecker
pre-checks lost enough information to drop every
finding in those CWEs.

### R38c (rollback)

The hook is disabled. R37.x numbers are restored
(numbers pending the R38c re-run).

## Numbers (R37.x baseline; R38b shown for
context)

| Metric | R37.x | R38b | R38c (rollback) |
|--------|-------|------|-----------------|
| TP | 19928 | 19304 | 19928 (expected) |
| FP | 6603 | 6987 | 6603 (expected) |
| FN | 23855 | 20580 | 23855 (expected) |
| TN | 35531 | 32897 | 35531 (expected) |

Per-CWE the R38b regression was concentrated in
Cwe122 (373 TP, 89 FP, 3526 FN, 3810 TN → 0
across the board, -7798 files) and Cwe680 (the
same collapse). Cwe369 / Cwe134 / Cwe590 had
modest TP drops.

## Lessons

The "skip dead-side predecessor" rule is
checker-dependent: some checkers want the dead
side's pre-state to confirm a const-def
pre-condition, others want the live side only.
A correct R-round needs a *per-checker* dead-edge
predicate (or a global "live-edge-only" flag the
checkers opt into), not a uniform one in
GuardCollector.

## Tests

- `fathom-tac`: 146 tests, 0 fail.
- `fathom-dfa`: 268 tests, 0 fail.

## Files changed

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GuardCollector.java`
  - `isReachedOnlyThroughDeadConstBranch(fn, pred, sink)`
    and `isDeadSideOfConstBranch(src, targetLabel)`
    added (preserved for R39+ work; currently
    disabled).

## Out of scope (R39+)

- **Per-checker dead-edge model**: rather than
  GuardCollector making the call, each checker
  (DivideByZero, IntegerOverflow, OutOfBounds,
  NullPtrDereference) opts into the live-edge
  mode. R39 will add a parameter to
  `GuardCollector.collectFor` and route the
  checkers through it.
- **Cwe121/122 buffer-size tracking** (~4700 FN
  combined; ~600 FP combined).
- **Cwe134 taint** (~3000 FN).
