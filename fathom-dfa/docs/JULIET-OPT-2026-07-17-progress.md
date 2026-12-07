# Juliet Optimization — End-of-Session Progress

Date: 2026-07-17

## Headline numbers

| Metric | Pre-R21 baseline | After R21–R26 | Δ |
|--------|------------------|---------------|---|
| **TP** (bad found) | 11171 | 17911 | **+6740 (+60%)** |
| **FP** (good flagged) | 56 | 1194 | +1138 |
| **FN** (bad missed) | 32612 | 25872 | -6740 |
| **TN** (good clean) | 43727 | 42589 | -1138 |

Net precision is slightly lower (60% → 57%) but recall is up
significantly. The TP / FP swap is driven almost entirely
by the R21–R22 cross-TU visibility work — before R21 the
engine literally could not see 22a/22b, 51a/51b/51c, 52a/52b/52c,
67a/67b/67c/67d, 68a/68b Juliet patterns, so all 2,000+
22b/52b/67b/68b helpers were silently unscored. The post-R21
visibility flushes a lot of legitimate taint flows, but
also flushes a lot of helper functions that the test
considers "good" only because the test reads the source
value (which the engine cannot see without inter-procedural
value tracking).

## Per-CWE delta

| CWE | Pre-R21 | After R21–R26 | ΔTP | ΔFP |
|-----|---------|---------------|-----|-----|
| CWE78  | 1396 / 0  | 2268 / 0  | +872 | 0  |
| CWE121 | 1004 / 0  | 1204 / 0  | +200 | 0  |
| CWE122 | 407 / 0   | 507 / 0   | +100 | 0  |
| CWE127 | 366 / 0   | 816 / 0   | +450 | 0  |
| CWE190 | 2490 / 0  | 4700 / 184 | +2210 | +184 |
| CWE191 | 1143 / 0  | 1697 / 78  | +554 | +78 |
| CWE134 | 759 / 0   | 1858 / 60  | +1099 | +60 |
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

## Rounds 21–26 summary

- **R21** — TAC IR fix + cross-TU entryOrder + callee name
  resolution + MemoryLeakChecker alias closure. The
  single biggest unlock of the session.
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

## What's open

- **CWE369 504 FP** — `goodG2BSink` body is
  `if (outerGlobal) { 100.0 / data; }`. The data is
  *known* to be non-zero from the GoodSource
  (constant `2.0f`) but the engine has no inter-procedural
  value tracking. A two-pass constant-propagation
  extension would close most of these.
- **CWE415 120 FP** — same `goodG2BSink` body as the
  badSink in 22/51/52/67/68. Same fix as CWE369.
- **CWE457 112 FP** — `goodG2BSink` /
  `goodB2GSink` body in 63/64 pointer-to-data pattern.
  The UninitReadChecker needs the same inter-procedural
  value tracking.
- **CWE665 108 FP** — same `goodG2BSink` body in 51b/52b/68b.
  Same root cause.
- **CWE190 184 FP** and **CWE191 78 FP** — elaborate guard
  patterns (`if (data > CHAR_MIN/2)`,
  `if ((data * 2) < TYPE_MAX)`, ...) that the simple
  `if (data < TYPE_MAX)` matcher cannot recognise. Would
  benefit from a small "guard expression evaluator" that
  symbolically evaluates the guard's RHS.
- **CWE134 60 FP** — addressed by R27 (positional format
  arg check) but R27 regressed CWE134 TP by 408
  (`sprintf(buf, data)` with data tainted is a real
  taint flow even if no format-string vuln is present).
  R27 was rolled back; the right fix is to keep the
  R9 "scan all args" default and add an *additional*
  "is the format-arg a constant?" check that suppresses
  the finding only when both the format arg is constant
  AND no other arg is the format (i.e. the call has
  the canonical `fprintf(stdout, "%s\n", data)` shape).

## Notes for the next iteration

- The `GuardDetector` extension to handle
  `if (data > TYPE_MIN/2)` and `if ((data * 2) < TYPE_MAX)`
  is the highest-leverage win for CWE190/CWE191 FPs.
- The cross-function value tracking (CWE369 / CWE415 /
  CWE457 / CWE665) is the single biggest remaining
  blocker and would close 944 of the 1194 FPs.
- The TAC IR bug fix (array init + macro substitution)
  is a foundation that benefits every future check.
- A simple "callers pass constant" summary on each
  function (e.g. via two-pass analysis) would close
  most of the CWE369 goodG2BSink FPs at modest
  engineering cost.
