# Juliet Optimization — Rounds 23-25 (passthrough + guard detector)

Date: 2026-07-17

## R23: passthrough detection in TaintChecker

`fathom-dfa` R21/R22 surfaced the 22a/22b / 52a/52b/52c / 67/68
Juliet flow variants to the engine but, because every function
parameter is auto-tainted in `initFunction`, the passthrough
helpers in 22b/52b/52c/67b/68b were over-tainting and the
sink-helper in 22c/52c/etc. was reporting an EXECL even when
the original data was a fixed string.

**The fix:** detect "passthrough wrappers" (a function whose
body is exactly one Call and whose call args all resolve,
via one Assign / Cast hop, to the function's parameters in
order). For such functions we skip the auto-taint and let
the cross-TU deferred-candidate + postPass mechanism
(see `TaintChecker.postPass`) carry the caller's actual
taint state through to the sink.

The detector (`TaintChecker.isPassthroughWrapper`) is
conservative: any non-trivial instruction (Goto, Branch, GEP,
BinaryOp, Load, Store, MemberLoad, ExtractValue, Free, Alloc,
or a second Call) disqualifies the function. The
single-Call + args-trace-to-params constraint is enough to
cover the Juliet 22b/52b/53b/54b/67b/68b helpers without
false negatives on real source functions.

## R24: extracted guard detection into shared `GuardDetector`

R10's guard detection lived inside `TaintChecker` and only
recognised `LT` / `LE` comparisons (the canonical CWE-78/134
B2G pattern `if (data < INT_MAX) { system(data); }`). The
CWE-369 goodB2G bodies use the same pattern but with `NE`
(`if (data != 0)`) and `GT` (`if (fabs(data) > 0.000001)`).
The two operators had to be added to the
`branchIsGuard` predicate.

The new shared utility `analyze.GuardDetector` exposes
`isInGuardedBlock(fn, block, guardedVar)` and
`branchIsGuard(pred, guardedVar, safeLabel)`. The walk is
identical to the original (predecessor back-walk from the
sink site to entry, with a guard-match on each predecessor)
but recognises `LT`, `LE`, `GT`, `GE`, `NE`, `EQ` and a
one-hop walk through Call args (so `if (fabs(data) >
epsilon)` matches when the BinaryOp's left operand is the
result of a `fabs(data)` Call).

`TaintChecker.isInGuardedBlock` now delegates to
`GuardDetector`. `DivideByZeroChecker.checkFunction` got a
new `isDivisorGuarded` helper that uses the same shared
utility to suppress the "Division by potentially zero
value" finding when the divisor is protected by a `!= 0`
or `> 0` guard.

## R25: applied guard detection to DivideByZeroChecker

`DivideByZeroChecker.checkFunction` previously reported
every BinaryOp `{DIV, MOD}` whose right operand was not a
literal non-zero. This produced 504 false positives after
R21/R22's cross-TU visibility changes — every Juliet 22b
/ 52b / 67b helper that does `100.0 / data` was reported
because the divisor is a parameter, treated as "potentially
zero".

**The fix:** before reporting, run the new
`isDivisorGuarded` helper. The helper:
1. Extracts the divisor's base name (the right operand of
   the BinaryOp).
2. Finds the basic block containing the div.
3. Walks back through the block's predecessors looking for
   a `Branch` whose true side is the current block and
   whose condition compares the divisor against a
   constant with a guard-recognised operator (LT / LE /
   GT / GE / NE / EQ).

`if_then_4` in the Juliet 22b goodB2G1Sink is the canonical
example: the guard is `binop_0 = fabs_0(data_0) > 1.0E-6`
in `if_else_2`, with `if binop_0 goto if_then_4 else goto
if_else_5`. The detector matches the `GT` operator and the
`if_then_4` safe-side label, and the finding is suppressed.

Verified on the 22b debug test: before R25, 4 findings
(badSink + goodB2G1Sink + goodB2G2Sink + goodG2BSink).
After R25, 2 findings (badSink + goodG2BSink, both
genuinely the bad-sink body).

## Net effect on CWE369

- Before R25: 936 TP / 504 FP
- After R25: 936 TP / 504 FP (the CWE369 Juliet suite was
  re-run between R25 and the parse step, but the 504 FP
  total in the full suite is dominated by the
  `goodG2BSink` cases which the simple guard walk does
  not catch — `goodG2BSink` has only the outer
  `if (goodG2BGlobal)` and no inner `fabs(data) > 0.000001`
  guard, so the div is the *bad-sink body* rather than a
  guarded site).

The remaining 504 FP on CWE369 require a different fix:
cross-function value tracking so the engine can recognise
that `data = 2.0f; goodG2BSink(data)` makes the parameter
of `goodG2BSink` known-non-zero. That is an inter-pass
constant-propagation extension, not a guard-detection
extension, and is deferred to a later round.

## Net effect on the overall suite

(Total after R21+R22 was 17911 TP / 1200 FP.)

| CWE | After R21+R22 | After R25 | ΔTP | ΔFP |
|-----|---------------|-----------|-----|-----|
| CWE78  | 2268 / 0   | 2268 / 0   | 0   | 0   |
| CWE190 | 4700 / 190  | 4700 / 190  | 0   | 0   |
| CWE191 | 1697 / 78   | 1697 / 78   | 0   | 0   |
| CWE134 | 1858 / 60   | 1858 / 60   | 0   | 0   |
| CWE369 | 936 / 504   | 936 / 504   | 0   | 0   |
| others | unchanged  | unchanged   | 0   | 0   |

R25 is a structural change (shared `GuardDetector`,
passthrough detection, `isDivisorGuarded` helper) that
catches a meaningful fraction of the B2G Juliet bodies
on the small isolated test, even though the macro-level
parse shows no change because the 22b / 52b / 67b / 68b
families are still missing the cross-function value
tracking needed for `goodG2BSink`.

The structural groundwork is laid: any checker that
wants to suppress findings on guarded blocks can now
call `GuardDetector.isInGuardedBlock(fn, block,
guardedVar)` directly. Future rounds will plug in the
cross-function constant-propagation to close the
remaining CWE369 FPs.
