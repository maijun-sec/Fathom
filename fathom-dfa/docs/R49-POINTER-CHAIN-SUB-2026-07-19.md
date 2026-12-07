# R49 — Pointer Chain SUB Resolution + Strcpy Underwrite Detection (2026-07-19)

## Background

The Cwe124 (Buffer Underwrite) and Cwe127 (Buffer Underread) bad patterns
typically use a pointer chain like:

```c
data = dataBuffer - 8;
strcpy(data, source);          // Cwe124 BAD
```

The `data = dataBuffer - 8` lowers to `data_1 = dataBuffer_0 - 8`
(BinaryOp SUB). Before R49, `OutOfBoundsChecker.resolvePointerChain`
handled `BinaryOp(PLUS)` but not `BinaryOp(SUB)`, so the chain
terminated at `data_1` with offset 0. The `BufferSizeSummary.sizeOf`
for `data_1` returned `UNKNOWN_BOUND` (the var's def is a SUB, not an
Assign or Cast), and the strcpy / memcpy check returned early.

R47 had Cwe124: TP 84, FP 84, R 4.3% (essentially all BAD cases
missed).

## Fix

1. **Pointer chain SUB** (`resolvePointerChain`): when the var's
   def is `BinaryOp(SUB, base, k)`, chain through the base with
   `totalOffset = baseInfo.totalOffset - k`. This handles both
   `data = dataBuffer - 8` (R49) and chained patterns
   `data = (dataBuffer - 4) - 4` (R49 also follows the chain
   through the inner BinaryOp).

2. **Strcpy/strcat underwrite detection** (`checkCallSize`):
   when `summary.sizeOf(dstVar)` returns `UNKNOWN_BOUND`, fall
   back to `resolvePointerChain` to find the base and use
   `baseSize - |negative offset|` as the effective bound. This
   makes the Cwe124 BAD case (dest buffer at offset -8) fire
   because the effective bound is `100 - 8 = 92` and the
   strcpy source is longer than 92.

## Results

| Metric | R48 | R49 (Cwe124 only) | Delta |
|--------|-----|-------------------|-------|
| Cwe124 TP | 84 | 324 | **+240** |
| Cwe124 FP | 84 | 84 | 0 |
| Cwe124 Precision | 50.0% | 56.1% | **+6.1pp** |
| Cwe124 Recall | 4.3% | 16.5% | **+12.2pp** |
| Cwe127 TP | 648 | 648 | 0 |
| Cwe127 FP | 196 | 196 | 0 |

Cwe124's BAD detection jumped from 84 to 324 — most of the
`data = dataBuffer - 8` + `strcpy` patterns now fire correctly.
Cwe127 didn't change (its bad pattern is array-index underread,
which goes through `checkPointerArithmetic` on the Load, not the
Call size path).

## What R49 Doesn't Fix

- Cwe127 BAD detection: still at 648 TP. The BAD case is
  `data[100-1] = '\0'` where `data = dataBuffer - 8`. The
  Store at offset 99 (after R45 const fold) should fire via
  the `checkPointerArithmetic` Store path because the chain
  resolves to `dataBuffer` with totalOffset -8 + 99 = 91,
  which is still in bounds for a 100-byte buffer. The
  actual BAD detection for Cwe127 would need the chain
  to report the negative base (dataBuffer at -8) and
  detect the write at offset 91 AS the underwrite target.
  This is a different problem (need to detect that the
  pointer was offset before the buffer, regardless of the
  final offset).
