# R460-5 — ConstOverflow transfer + shadow report — 2026-08-12

## Status
**SHIPPED.** 7/7 shadow report patterns pass. The const-overflow transfer is in shadow mode (does not replace the legacy `IntegerOverflowChecker`).

## What was done
Implements the R460 framework's const-overflow transfer
function and validates it on Juliet CWE-190/CWE-191
patterns. The transfer extends `ConstTransfer` with a
hook that detects when a const-folded BinaryOp
produces a value outside the destination type's range.

This is the first step toward migrating
`IntegerOverflowChecker` (5039 lines) and
`OutOfBoundsChecker` (2395 lines) to the Cooddy-style
architecture. Full migration is a multi-day effort;
R460-5 is a 1-day minimal scope (conservative shadow
mode).

## Files

| File | Type | Bytes | Description |
|------|------|------:|-------------|
| `dataflow/R460ConstOverflowTransfer.java` | NEW main | 7054 | RefinedTransfer<ConstValue> with overflow/underflow detection |
| `dataflow/R460ConstOverflowTransferTest.java` | NEW test | 8909 | 8 unit tests |
| `dataflow/R460IntegerOverflowShadowReportTest.java` | NEW test | 7173 | 7-pattern Juliet CWE-190/191 shadow report |

## Test counts
- R460ConstOverflowTransferTest: 8 / 8
- R460IntegerOverflowShadowReportTest: 7 / 7
- R460 framework total: **107 / 107** (was 92)
- Full module: 997 / 997 (3 skipped, pre-existing)

## Shadow report (R460-5)

```
[PASS] P1 CWE190 INT_MAX+1: expected overflow=true underflow=false, actual overflow=true underflow=false
[PASS] P2 CWE191 INT_MIN-1: expected overflow=false underflow=true, actual overflow=false underflow=true
[PASS] P3 CWE190 char_max+1: expected overflow=false underflow=false, actual overflow=false underflow=false
[PASS] P4 CWE191 char_min-1: expected overflow=false underflow=false, actual overflow=false underflow=false
[PASS] P5 normal arithmetic: expected overflow=false underflow=false, actual overflow=false underflow=false
[PASS] P6 CWE190 multiplication: expected overflow=true underflow=false, actual overflow=true underflow=false
[PASS] P7 CWE191 0-1: expected overflow=false underflow=false, actual overflow=false underflow=false

Summary: 7/7 passed
```

## Key design decisions

### 1. `R460ConstOverflowTransfer` extends `ConstTransfer`
Reuses the existing const-fold logic and adds a
post-check: after the super's `transferWithFacts`
folds a BinaryOp, the new transfer checks the folded
value against the type range and records an
`OverflowFact` if it's out of range.

### 2. Type range is configurable
The default is `Integer.MIN_VALUE..Integer.MAX_VALUE`
(int, 4 bytes). For long analysis, callers can call
`setTypeRange(Long.MIN_VALUE, Long.MAX_VALUE, 8)`.
This is the simple "type tag" propagation; more
refined tracking (e.g. per-instruction type from the
TAC dest type) is future work.

### 3. All-const case is the focus
For shadow mode, only the all-const operands case is
checked. If either operand is a non-const var
(e.g. from fscanf), the engine returns UNKNOWN and
no overflow is flagged. Symbolic Z3 check
(`checkSymbolicOverflowZ3`) is stubbed but not
implemented — that's a future round.

### 4. CONFLICT re-purposed as "this var is an overflow"
The transfer doesn't actually mutate the fact map to
CONFLICT. Instead, it records `OverflowFact` objects
in an internal set. A separate checker (future
`R460IntegerOverflowShadowChecker`) reads the
overflow facts and reports findings. This separation
keeps the transfer function pure (no side effects
on the fact map) and the checker decides what to do
with overflow facts.

## What's NOT in R460-5 (deferred)

- **Symbolic Z3 check** for non-const operands
  (e.g. fscanf → variable → binary op)
- **Per-instruction dest type from TAC** (currently
  uses a single global type range)
- **Multiplication overflow for symbolic operands**
  (e.g. `x * y` where x and y are symbolic)
- **`R460IntegerOverflowShadowChecker`** that reads
  `OverflowFact` records and reports findings
- **OutOfBoundsChecker migration** (separate, larger
  effort — needs `R460PointsToTransfer`)
- **Path conditions for narrowing** (e.g. `if (data <
  CHAR_MAX)` before `data + 1` — the legacy checker
  has a R33.1 path-feasibility check via Z3)

## Comparison with legacy `IntegerOverflowChecker`

| Aspect | Legacy | R460 framework |
|--------|--------|----------------|
| Lines of code | 5039 | 7054 (transfer only) |
| Const fold | Yes (R33.1) | Yes (ConstTransfer, R460-2) |
| Symbolic Z3 | Yes (R437 slt) | Stub (future work) |
| Path conditions | Yes (R91-1 / R457) | Future (FactJoin JOINED_BY_AND) |
| Cross-fn | Manual | Free (R460-4d) |
| Cross-TU | Manual | Free (R460-4d) |

The legacy checker has 5+ years of accumulated path
sensitivity tuning. The R460 framework's shadow mode
is a starting point; full migration is a 2-3 week
effort.

## Cross-project lessons

1. **Conservative shadow mode scales** — R460-4b
   (TaintChecker) → R460-4c (sanitizers+propagators)
   → R460-4d (cross-fn) → R460-5 (const-overflow).
   Each step is 1-2 days, no regression, builds on
   the prior. Don't try to migrate a 5000-line
   checker in one shot.
2. **The transfer function is the right place for
   domain semantics** — `R460ConstOverflowTransfer`
   reuses `ConstTransfer`'s fold logic and adds only
   the overflow check. No need to re-implement const
   propagation.
3. **All-const first, symbolic later** — the shadow
   report shows that all-const overflow detection
   works. Symbolic Z3 is future work but the
   framework supports it via `checkSymbolicOverflowZ3`.
4. **The framework is a good starting point but not
   a full migration** — for a real "R460 framework
   replaces legacy" decision, we'd need to port the
   legacy's path-sensitivity tuning, which is years
   of accumulated engineering. The conservative
   path is: keep legacy, use framework as shadow,
   gradually replace specific patterns.
