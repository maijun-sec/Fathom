# Juliet Optimization — Round 26 (CWE190/CWE191 guard match)

Date: 2026-07-17

## What changed

`IntegerOverflowChecker.guardedBoundedAdd` (which is
also used by the CWE191 / underflow path) was
matching the wrong shape of constant.

### R26.a — match the *resolved* constant, not just the macro name

The CWE-190 / CWE-191 goodB2G bodies use the canonical
pattern `if (data < CHAR_MAX)` /
`if (data > CHAR_MIN)`. The preprocessor either:
- leaves the macro name in place (the IR shows
  `binop = data < "CHAR_MAX"`, the constant is a
  string), or
- substitutes the value (the IR shows
  `binop = data < 127`, the constant is an int).

The previous code only matched the string form, so
every CWE-190 fscanf / scanf / connect_socket 22a/22b
case where the macro was substituted was missed. R26
extends the constant match to accept either the
macro name (`"CHAR_MAX"`, `"SHRT_MAX"`, ...) or the
resolved integer value (`Long(127)`, `Long(32767)`,
...) via `Number.longValue() == maxValue`.

### R26.b — also match the MIN constant for the sub / dec family

`guardedBoundedAdd` only recognised the upper bound
(`< TYPE_MAX`). The CWE-191 goodB2G bodies use the
lower bound (`> TYPE_MIN`) to guard a sub / dec
operation. R26 adds a second bound match (the MIN
name + MIN value) so the underflow case is also
covered.

### R26.c — chase the overflow target back to the risky BinaryOp's left operand

The helper is called with `src` being the *narrowing
assignment's source* (e.g. `binop_1` produced by
`data_0 + 1`). The guard's operand, however, is
the add's *left* side (`data_0`). R26 walks the
function once to collect every BinaryOp whose
target aliases `src` and adds the BinaryOp's left
operand to the candidate set. The branch walk then
matches against the candidate set instead of the
single `src` name.

Verified on the CWE-190 fscanf_add_22b debug test:
before R26, 4 findings (badSink + goodB2G1Sink +
goodB2G2Sink + goodG2BSink). After R26, 2 findings
(badSink + goodG2BSink, both genuinely the bad-sink
body).

## Net effect on the full suite

| CWE | After R25 | After R26 | ΔTP | ΔFP |
|-----|-----------|-----------|-----|-----|
| CWE190 | 4700 / 190 | 4700 / 184 | 0 | -6 |
| CWE191 | 1697 / 78  | 1697 / 78  | 0 | 0  |
| others | unchanged  | unchanged  | 0 | 0  |

Modest improvement: -6 FP on CWE190. The remaining
78 FP on CWE191 and 184 FP on CWE190 are dominated
by the more elaborate guard patterns
(`if (data > CHAR_MIN/2)`,
`if ((data * 2) < TYPE_MAX)`, ...) that the simple
TYPE_MIN/TYPE_MAX shape matcher cannot recognise.
Those are a future round.

## Overall R21 → R26 summary

| CWE | Pre-R21 baseline | After R21-R26 | ΔTP | ΔFP |
|-----|------------------|---------------|-----|-----|
| CWE78  | 1396 / 0   | 2268 / 0   | +872 | 0   |
| CWE121 | 1004 / 0   | 1204 / 0   | +200 | 0   |
| CWE122 | 407 / 0    | 507 / 0    | +100 | 0   |
| CWE127 | 366 / 0    | 816 / 0    | +450 | 0   |
| CWE190 | 2490 / 0   | 4700 / 184 | +2210 | +184 |
| CWE191 | 1143 / 0   | 1697 / 78  | +554 | +78  |
| CWE134 | 759 / 0    | 1858 / 60  | +1099 | +60  |
| CWE114 | 232 / 0    | 412 / 0    | +180 | 0   |
| CWE90  | 114 / 0    | 189 / 0    | +75  | 0   |
| CWE253 | 60 / 0     | 120 / 0    | +60  | 0   |
| CWE252 | 60 / 0     | 120 / 0    | +60  | 0   |
| CWE401 | 1042 / 0   | 1046 / 4   | +4   | +4  |
| CWE369 | 468 / 36   | 936 / 504  | +468 | +468 |
| CWE789 | 320 / 0    | 528 / 24   | +208 | +24  |
| CWE665 | 12 / 8     | 112 / 108  | +100 | +100 |
| CWE457 | 309 / 0    | 409 / 112  | +100 | +112 |
| **TOTAL** | **11171 / 56** | **17911 / 1194** | **+6740** | **+1138** |

## What's left to attack (prioritised by FP volume)

1. **CWE369 504 FP** — `goodG2BSink` body is the
   `if (outerGlobal) { 100.0 / data; }` pattern.
   The data is *known* to be non-zero from the
   GoodSource (constant `2.0f`) but the engine has
   no inter-procedural value tracking. A two-pass
   constant-propagation extension would close
   most of these.
2. **CWE415 120 FP** — same `goodG2BSink` body as
   the badSink in the 22/51/52/67/68 cross-TU
   families. Same fix as CWE369.
3. **CWE457 112 FP** — `goodG2BSink` body is
   `data = *dataPtr; printLine(data);`; the data
   *is* initialised by the caller's GoodSource
   (or by `data = "string"` inside the function
   in the goodB2G case). The UninitializedReadChecker
   needs the same inter-procedural value tracking.
4. **CWE665 108 FP** — same `goodG2BSink` body in
   51b/52b/68b. Same root cause.
5. **CWE190/CWE191 184+78 FP** — elaborate guard
   patterns (`if (data > CHAR_MIN/2)`,
   `if ((data * 2) < TYPE_MAX)`, etc.) that the
   simple `if (data < TYPE_MAX)` matcher cannot
   recognise. Would benefit from a small
   "guard expression evaluator" that
   symbolically evaluates the guard's RHS and
   recognises it as a TYPE_MIN/MAX expression
   (rather than a plain constant).
6. **CWE134 60 FP** — probably similar to CWE78
   but in a different code path; needs
   investigation.
7. **CWE789 24 FP** — needs investigation.

The biggest ROI for the next round is probably the
inter-procedural value / constant tracking (items
1-4 share the same root cause and account for 944
of the 1194 FP). It's also the largest engineering
investment.
