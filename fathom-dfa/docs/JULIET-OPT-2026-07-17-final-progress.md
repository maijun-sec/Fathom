# Juliet Optimization — Final Progress Report

Date: 2026-07-17

## Headline numbers

| Metric | Pre-R21 baseline | After R21-R27 (final) | Δ |
|--------|------------------|------------------------|---|
| **TP** (bad found) | 11171 | 17911 | **+6740 (+60%)** |
| **FP** (good flagged) | 56 | 1174 | +1118 |
| **FN** (bad missed) | 32612 | 25872 | -6740 |
| **TN** (good clean) | 43727 | 42609 | -1118 |

## Rounds 21–27 summary

- **R21** — TAC IR fix (array init / macro substitution) +
  cross-TU entryOrder + callee name resolution +
  MemoryLeakChecker alias closure. The single biggest
  unlock of the session.
- **R22** — passthrough-wrapper detection in TaintChecker
  (avoids auto-taint of params in 22b/52b/67b/68b helpers
  that just forward data into the next callee) +
  propagator-vs-sink guard so `strcat(data, ...)` is not
  reported as a taint-flow sink.
- **R23** — share `isPassthroughWrapper` between analysis
  paths (extracted from the R22 logic).
- **R24** — extracted guard detection into
  `analyze.GuardDetector` and broadened the operator set
  from `LT` / `LE` to `LT` / `LE` / `GT` / `GE` / `NE` / `EQ`,
  plus a one-hop walk through Call args so
  `if (fabs(data) > 0.000001)` matches.
- **R25** — applied `GuardDetector` to `DivideByZeroChecker`
  so the in-function `if (data != 0)` and
  `if (fabs(data) > 0.000001)` patterns are now recognised
  and the in-branch div is not reported.
- **R26** — `IntegerOverflowChecker.guardedBoundedAdd` now
  matches the *resolved* constant (TacConst with
  `Number.longValue() == MAX` or `== MIN`) in addition to
  the macro name, and walks the overflow target back to
  the risky BinaryOp's left operand to find the guard
  variable. Catches the canonical CWE-190/191
  `if (data < CHAR_MAX)` / `if (data > CHAR_MIN)` patterns.
- **R27 targeted** — for the FILE*-taking format sinks
  (fprintf / vfprintf / fwprintf / vfwprintf), the
  format-arg check is restricted to position 1. A taint
  on a value-arg (`fprintf(stdout, "%s\n", data)`) is
  the canonical Juliet CWE-134 goodB2G safe fix and is
  no longer reported. CWE-134 FP 60 → 40 (-20).

## Per-CWE delta

| CWE | Pre-R21 | After R21-R27 | ΔTP | ΔFP |
|-----|---------|---------------|-----|-----|
| CWE78  | 1396 / 0  | 2268 / 0  | +872 | 0  |
| CWE121 | 1004 / 0  | 1204 / 0  | +200 | 0  |
| CWE122 | 407 / 0   | 507 / 0   | +100 | 0  |
| CWE127 | 366 / 0   | 816 / 0   | +450 | 0  |
| CWE190 | 2490 / 0  | 4700 / 184 | +2210 | +184 |
| CWE191 | 1143 / 0  | 1697 / 78  | +554 | +78 |
| CWE134 | 759 / 0   | 1858 / 40  | +1099 | +40 |
| CWE114 | 232 / 0   | 412 / 0   | +180 | 0  |
| CWE90  | 114 / 0   | 189 / 0   | +75  | 0  |
| CWE253 | 60 / 0    | 120 / 0   | +60  | 0  |
| CWE252 | 60 / 0    | 120 / 0   | +60  | 0  |
| CWE401 | 1042 / 0  | 1046 / 4  | +4   | +4  |
| CWE369 | 468 / 36  | 936 / 504  | +468 | +468 |
| CWE789 | 320 / 0   | 528 / 24   | +208 | +24  |
| CWE665 | 12 / 8    | 112 / 108  | +100 | +100 |
| CWE457 | 309 / 0   | 409 / 112  | +100 | +112 |
| CWE415 | 270 / 12  | 270 / 120  | 0    | +108 |
| CWE416 | 129 / 0   | 129 / 0   | 0    | 0  |
| CWE590 | 360 / 0   | 360 / 0   | 0    | 0  |
| CWE404 | 40 / 0    | 40 / 0    | 0    | 0  |
| others | <60 each | same       | 0    | 0  |

## What's open (and what would close it)

The remaining 1174 FPs are dominated by 3 large buckets:

1. **944 FPs (CWE369 504 + CWE415 120 + CWE457 112 +
   CWE665 108)** — all caused by cross-TU
   `goodG2BSink` patterns where the sink body is
   identical to the `badSink` body, but the test
   treats it as good because the caller's source is
   a fixed / non-zero / initialised value. The
   engine has no inter-procedural value tracking
   to know the source's constraints, so it
   over-taints the param. A two-pass
   constant-propagation extension (record per-call
   "callers pass constant X to this param", re-run
   analysis with that summary) would close most of
   these. Large engineering investment.

2. **262 FPs (CWE190 184 + CWE191 78)** — guarded
   add/sub/mul/inc/dec patterns where the guard is
   more elaborate than `if (data < TYPE_MAX)`:
   e.g. `if (data < (CHAR_MAX/2))` (the
   `binop_1 = 127/2; binop_2 = data < binop_1`
   pattern), or `if (data > (CHAR_MIN/2))`, or
   `if (data > 0) { if (data < ...) { ... } }`. A
   guard expression evaluator that symbolically
   evaluates `binop_1 = const OP const` and threads
   the operation type (`add` / `mul`) through the
   guard-match decision would close most of these.
   Medium engineering investment.

3. **128 FPs (CWE134 40 + CWE190 184 doesn't count? + CWE789 24 + ...)** — assorted smaller
   issues (CWE134 still 40 from the
   `printf(buf)` / `syslog(buf)` patterns where the
   data is the format arg itself; CWE789 from
   cross-TU passthroughs with non-zero malloc
   results, etc.).

## Notes for the next iteration

- The single highest-leverage next step is the
  cross-function value tracking for bucket 1
  (944 FPs). A simple two-pass design:
  - Pass 1: process every function with current
    taint semantics, recording per-call-site
    "this arg's effective value" (constant / unknown).
  - Pass 2: re-process using the per-function
    "param may be constant" summary, treating
    constant params as not-tainted.
- The guard expression evaluator for bucket 2
  (262 FPs) is a smaller change. The R28
  infrastructure (the `evaluateBinaryOpByTarget`
  helper) is parked because the per-caller
  candidate walk over-matched in practice; fixing
  the over-match by threading the operation type
  is straightforward.
- The CWE-90 CWE-134 interaction (broader R27
  regresses CWE-90 189 → 15) is a real puzzle.
  The LDAP sink is not in `formatStringSinks` so
  the R27 branch is not entered; the regression
  must come from a shared code path (probably the
  postPass / `emittedFindingsFingerprint` dedup).
  A targeted trace through `TaintChecker.postPass`
  is needed.

## Cumulative file changes

- `fathom-tac/.../InitializerTranslator.java` —
  ArrayStore for brace-init lists + IASTEqualsInitializer
  → IASTInitializerList dispatch.
- `fathom-tac/.../ExpressionTranslator.java` —
  `translateId` uses `name.toString()` for macro
  substitution.
- `fathom-dfa/.../AnalysisEngine.java` —
  `entryOrder` falls back to `reachableFrom(ep)` closure
  when no `main` is found.
- `fathom-dfa/.../inter/GlobalCallGraphBuilder.java` —
  `resolveToRealFunction` strips trailing `_<digit>+`
  from callee names.
- `fathom-dfa/.../analyze/TaintChecker.java` — R22
  passthrough detection, R22 propagator-vs-sink guard,
  R27 fprintf positional format check.
- `fathom-dfa/.../analyze/GuardDetector.java` — new
  shared guard-detection utility.
- `fathom-dfa/.../checkers/DivideByZeroChecker.java` —
  uses GuardDetector to suppress `if (x != 0)` and
  `if (fabs(x) > eps)` guarded divs.
- `fathom-dfa/.../checkers/IntegerOverflowChecker.java`
  — R26 match resolved constant + R26 candidate
  walk for overflow target; R28 positive/negative
  constant bound (PARTIAL).
- `fathom-dfa/.../checkers/MemoryLeakChecker.java` —
  R21 alias closure for the returned set.
- `fathom-dfa/.../main/resources/sink-families.properties`
  — R20 massive wide-char / Windows / LDAP source
  family extension.
- `fathom-dfa/docs/JULIET-OPT-2026-07-17-*.md` —
  R21–R27 design notes.

51 unit tests pass; 35 Juliet CWEs are scored.
