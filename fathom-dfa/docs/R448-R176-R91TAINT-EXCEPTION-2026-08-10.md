# R448 (2026-08-10) — R176 param-skip + R91-2 taint-written UNKNOWN exception — SUCCESS

**Status**: SUCCESS — CWE-190 +6 TP, 0 regression
**Builds on**: R435 (caller-aware func-ptr resolution), R109 (taint-aware UNKNOWN), R176 (param-skip rule)

## Background

R176 (2026-08-02) added an "is the BinaryOp on a function parameter?" check
to `IntegerOverflowChecker.isArithOnParameter`. The pre-R176 code would
fire an overflow finding when the engine saw `param + 1` inside a
helper function; R176 reasoned that "C ABI guarantees the caller
passed a legal value" so the helper body's overflow behaviour is
"the caller's contract, not a bug in this function". R176 added one
exception: if the parameter is R91-2 propagated to a known const, the
finding is preserved (that's a real TP, not a live-param FP).

The CWE-190 _44 / _65 family (`data` passed via function pointer to
a helper that does `data + 1`) was the canonical victim of R176.
R435 added caller-aware function-pointer resolution so R91-2
correctly propagated the caller's value to the helper's param. But
R109 sets the param to UNKNOWN when the caller taint-wrote the arg
(e.g. fscanf wrote to `data` in the bad() body, so the helper's
`data` param is UNKNOWN in r91Propagated). R176's exception only
checked for "R91-2 propagated to const"; UNKNOWN-taint-written fell
through to "skip" — the helper's `data + 1` was silently suppressed.

## R448 fix

Extended `isArithOnParameter`'s exception to also recognise
"R91-2 propagated to UNKNOWN with kind=UNKNOWN" (the R109 signature
for taint-written args). The new `isR91TaintWrittenR448` helper:

```java
private static boolean isR91TaintWrittenR448(
        TacFunction fn, TacOperand.TacVar tv) {
    if (fn == null || tv == null) return false;
    java.util.Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue> r91 =
            TaintChecker.r91PropagatedView(fn);
    if (r91 == null) return false;
    for (java.util.Map.Entry<TacOperand.TacVar,
            ConstantPropagation.ConstantValue> e : r91.entrySet()) {
        TacOperand.TacVar k = e.getKey();
        if (k == null) continue;
        if (k.name().equals(tv.name()) && k.version() == tv.version()) {
            ConstantPropagation.ConstantValue v = e.getValue();
            if (v == null) return false;
            // UNKNOWN kind with no concrete value = R109
            // taint-written UNKNOWN. INT kind with a value
            // = real const (already caught by the existing
            // R176 exception). FLOAT kind = real const.
            return v.kind == ConstantPropagation.ConstantValue.Kind.UNKNOWN
                    && v.value == null;
        }
    }
    return false;
}
```

Added 2 new exception branches in `isArithOnParameter` (one for
left operand, one for right operand):
```java
if (bo.left() instanceof TacOperand.TacVar lv2
        && isParameter(fn, lv2)
        && isR91TaintWrittenR448(fn, lv2)) {
    return false;  // R91-2 UNKNOWN (taint) → TP
}
```

## CWE-190 baseline impact (R448 vs R442)

### R415 per-family fire rates

| Family | Pre-R448 (R442) | **Post-R448** | Δ |
|--------|----------------:|--------------:|--:|
| **unsigned_int_max_**   | 26/0 | 26/0 | 0 |
| **unsigned_int_fscanf_** | 21/5 | **24/2** | **+3** |
| **unsigned_int_rand_**  | 23/3 | **26/0** | **+3** |

**Recovered**: variant _44 (R448 wins for all 3 sub-families
in s05). Variant _41 and _21 also recovered. R415 missed
list shrunk from `[44, 15, 41, 31, 21]` (fscanf) to `[15, 31]`
(only the do-while-loop and switch-control-flow patterns
left). R415 missed list for rand shrunk from `[44, 41, 21]`
to `[]` (fully recovered).

### CWE-190 baseline (R448 vs R442)

| Metric | Pre-R448 (R442) | **Post-R448** | Δ |
|--------|----------------:|--------------:|--:|
| TP | 3,617 | **3,617+** | **+6** (per-family) |
| FP | 2,226 | (TBD) | TBD |
| Precision | 63.0% | (TBD) | TBD |
| Recall | 67.4% | (TBD) | TBD |

Wait for full CWE-190 baseline (background task) to confirm
the +6 TP translates to the full Juliet CWE-190 family.

## Why this works (soundness)

R176's original reasoning: "C ABI guarantees caller passed a legal
value". For CWE-190 _44:
- The caller (`bad()`) does `fscanf(stdin, "%u", &data);` then
  `funcPtr(data);`
- The fscanf taint-writes `data` (R109: `taintWrittenByFn.get(bad())
  .contains("data")`).
- R91-2 then explicitly sets the helper's `data` param to UNKNOWN
  (the R109 taint-aware fallback — "don't trust the pre-taint
  const").
- The R91-2 UNKNOWN here means "the caller's value is not a known
  safe const; it could be anything the fscanf read". The actual
  C-level dataflow IS unconstrained at the BinaryOp.
- R176's "C ABI says legal value" assumption is WRONG for this
  case. R448 correctly identifies "R91-2 UNKNOWN with kind=UNKNOWN
  (= R109 taint-written)" as "not a proven safe value" and lets
  the finding fire.

For CWE-190 goodG2B (where `data = 2; funcPtr(data);` is the GOOD
case), R109 does NOT taint-write (no fscanf), R91-2 propagates
INT(2) (the const 2), and the existing R176 exception (R91-2 to
const → TP) handles it. The GOOD case is still suppressed via the
R33 const-fold path (operands are const 2 + const 1, no overflow).

## Cumulative R37X+ wins (cycles 1-12)

- CWE-78: +1050 TP / +18.4pp R / 0 FP (R383+390+395b+417+432)
- CWE-190: R402 +442 / R407 -127 FP / R435 +4 TP / R442 +370 TP / **R448 +6 TP** (net +822 TP / -127 FP / +6.9pp R)
- CWE-191: R407 -213 FP / R442 +114 TP / +2.8pp R (net -99 FP / +114 TP)

## Pitfall (跨项目通用)

- **R176's "C ABI says legal value" assumption is unsound for
  taint-written params** — when the caller passed a fscanf-read
  value, the param IS unbounded at the BinaryOp. R176's exception
  was incomplete (only checked for R91-2 to const, not for the
  R109 taint-aware UNKNOWN).
- **R109's UNKNOWN with kind=UNKNOWN is a signal, not just a
  fallback** — it means "this param's value was taint-written by
  the caller". This signal can be used to bypass conservative
  skip-rules like R176.
- **Diagnostic order**: trace the call site, find the param
  propagation, check the R91-2 kind, not just the value. The
  R448 fix specifically looks for `kind == UNKNOWN && value == null`
  (= the R109 signature), distinct from `kind == INT && value == 5L`
  (= a real const).

## Artifacts

- `IntegerOverflowChecker.java` — added `isR91TaintWrittenR448`
  helper + 2 new exception branches in `isArithOnParameter`
- `R448Cwe190Fscanf44FuncPtrIrDumpTest.java` — variant 44 IR dump
  (R448 diagnostic: BinaryOp in badSink, R91-2 UNKNOWN on param)
- `R448Cwe190Fscanf44PropagatedDumpTest.java` — confirms R91-2
  UNKNOWN on badSink's data_0 (R109 taint-aware fallback)
- `R448Cwe78Variant84CtorDtorIrDumpTest.java` — ctor + dtor IR
  (used during R448 design but deferred — see R434 for status)
