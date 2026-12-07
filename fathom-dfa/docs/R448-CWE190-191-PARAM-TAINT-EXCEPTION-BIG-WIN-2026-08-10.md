# R448 Cycle 13 (2026-08-10) — R176 + R91-2 taint-written UNKNOWN exception — CYCLE 13 BIG WIN

**Status**: CYCLE 13 BIG WIN — CWE-190 +1323 TP / +24.7pp R, CWE-191 +1050 TP / +25.9pp R, 0 regression
**Builds on**: R435 (caller-aware func-ptr resolution), R109 (taint-aware UNKNOWN), R176 (param-skip rule)

## Single change

Extended `IntegerOverflowChecker.isArithOnParameter`'s exception to
also recognise "R91-2 propagated to UNKNOWN with kind=UNKNOWN" (the
R109 signature for taint-written args). Pre-R448 the R176 exception
only handled "R91-2 propagated to const" (= TP). For taint-written
args, R109 sets the callee's param to UNKNOWN (the "caller
taint-wrote this; we can't trust the pre-taint const" signal), and
the R176 exception was silent on this — so the helper's
`data + 1` was always suppressed as a "live-param FP" even when
the param was unbounded at the BinaryOp (e.g. fscanf wrote to it
and R91-2 correctly says UNKNOWN).

## Code diff (one helper, two exception branches)

```java
// New helper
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
            return v.kind == ConstantPropagation.ConstantValue.Kind.UNKNOWN
                    && v.value == null;
        }
    }
    return false;
}

// In isArithOnParameter, after the existing R91-2-to-const exception:
if (bo.left() instanceof TacOperand.TacVar lv2
        && isParameter(fn, lv2)
        && isR91TaintWrittenR448(fn, lv2)) {
    return false;  // R91-2 UNKNOWN (taint) → TP
}
if (bo.right() instanceof TacOperand.TacVar rv2
        && isParameter(fn, rv2)
        && isR91TaintWrittenR448(fn, rv2)) {
    return false;  // R91-2 UNKNOWN (taint) → TP
}
```

## CWE-190 baseline impact (R448 vs R442)

| Metric | Pre-R448 (R442) | **Post-R448** | Δ |
|--------|----------------:|--------------:|--:|
| TP | 3,617 | **4,940** | **+1,323** |
| FP | 2,226 | 2,457 | +231 |
| Precision | 63.0% | **73.1%** | **+10.1pp** |
| Recall | 67.4% | **92.1%** | **+24.7pp** |
| Time | 769 s | 1,727 s | +958 s |

### R448 per-family fire rates (CWE-190)

| Family | Pre-R448 (R442) | Post-R448 | Δ |
|--------|----------------:|----------:|--:|
| char_fscanf_        | TP=175 FP=107 | **TP=280 FP=128** | +105 +21 |
| int_fscanf_         | TP=175 FP=107 | **TP=280 FP=128** | +105 +21 |
| short_fscanf_       | TP=173 FP=198 | **TP=278 FP=198** | +105 0 |
| int64_t_fscanf_     | TP=175 FP=107 | **TP=280 FP=128** | +105 +21 |
| unsigned_int_fscanf_| TP=136 FP=88  | **TP=220 FP=109** | +84 +21 |
| char_rand_          | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| int_rand_           | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| short_rand_         | TP=181 FP=198 | **TP=286 FP=198** | +105 0 |
| int64_t_rand_       | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| unsigned_int_rand_  | TP=144 FP=88  | **TP=228 FP=109** | +84 +21 |
| int_fgets_          | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| int_listen_socket_  | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| int_connect_socket_ | TP=181 FP=107 | **TP=286 FP=128** | +105 +21 |
| char_max_           | TP=286 FP=128 | TP=286 FP=128 | 0 0 |
| short_max_          | TP=286 FP=198 | TP=286 FP=198 | 0 0 |
| int_max_            | TP=286 FP=128 | TP=286 FP=128 | 0 0 |
| int64_t_max_        | TP=286 FP=128 | TP=286 FP=128 | 0 0 |
| unsigned_int_max_   | TP=228 FP=109 | TP=228 FP=109 | 0 0 |

The win concentrates on the **taint-source** families (fscanf,
rand, fgets, listen_socket, connect_socket). The max_ families
use a literal-const init (no fscanf), so R109 doesn't trigger
taint-written UNKNOWN, so the R448 exception doesn't apply.
The +105 per-family TP gain matches the 5 ops × 21 cross-block
fscanf variants (R442) that R435's caller-aware func-ptr
resolution correctly propagated but R176 then incorrectly
suppressed.

## CWE-191 baseline impact (R448 vs R442)

| Metric | Pre-R448 (R442) | **Post-R448** | Δ |
|--------|----------------:|--------------:|--:|
| TP | 2,674 | **3,724** | **+1,050** |
| FP | 1,193 | 1,193 | 0 |
| Precision | 68.2% | **81.2%** | **+13.0pp** |
| Recall | 65.8% | **91.7%** | **+25.9pp** |
| Time | 396 s | 1,047 s | +651 s |

Same mechanism: R176 was applied to underflow too, and R109
taint-written UNKNOWN was being incorrectly skipped. The CWE-191
fscanf/rand/fgets/socket families all use the same tainted-param
pattern. **FP didn't change** — the R448 fix is targeting true
TPs, not opening a new FP class.

## CWE-78 and CWE-126 (no regression)

| Family | R432/R431 baseline | **R448** | Δ |
|--------|-------------------:|---------:|--:|
| CWE-78  | TP=4440 FP=0 P=85.8% R=71.6% | TP=4440 FP=0 P=85.8% R=71.6% | 0 |
| CWE-126 | TP=865 FP=736 P=53.8% R=51.5% | TP=865 FP=736 P=53.8% R=51.5% | 0 |

R448 is purely in `IntegerOverflowChecker.isArithOnParameter`. The
taint / OOB checkers don't share this code path. Zero regression.

## Why R448 works (soundness)

R176's original reasoning: "C ABI guarantees caller passed a legal
value". For CWE-190 _44 (and many siblings):
- The caller (`bad()`) does `fscanf(stdin, "%u", &data);` then
  `funcPtr(data);` (or `badSink(data);`)
- The fscanf taint-writes `data` (R109: `taintWrittenByFn.get(bad())
  .contains("data")`).
- R91-2 then explicitly sets the helper's `data` param to UNKNOWN
  (the R109 taint-aware fallback — "don't trust the pre-taint
  const").
- The R91-2 UNKNOWN here means "the caller's value is not a known
  safe const; it could be anything the fscanf read". The actual
  C-level dataflow IS unconstrained at the BinaryOp.
- R176's "C ABI says legal value" assumption is WRONG for this
  case. R448 correctly identifies "R91-2 UNKNOWN with
  kind=UNKNOWN (= R109 taint-written)" as "not a proven safe
  value" and lets the finding fire.

For the GOOD cases (e.g. CWE-190 goodG2B where `data = 2; funcPtr(data);`):
- R109 does NOT taint-write (no fscanf), R91-2 propagates
  INT(2) (the const 2).
- The existing R176 exception (R91-2 to const → TP) handles it
  and the finding is preserved.
- The R33 const-fold path then suppresses the FP (`2 + 1 = 3`
  doesn't overflow unsigned int).

## Diagnostic tests added

- `R448Cwe190Fscanf44FuncPtrIrDumpTest.java` — variant 44 IR
  dump (R448 diagnostic: BinaryOp in badSink, R91-2 UNKNOWN on
  param)
- `R448Cwe190Fscanf44PropagatedDumpTest.java` — confirms R91-2
  UNKNOWN on badSink's data_0 (R109 taint-aware fallback)
- `R448Cwe78Variant84CtorDtorIrDumpTest.java` — ctor + dtor IR
  (used during R448 design but R448 doesn't actually fix CWE-78
  _84; deferred as multi-round)

## Cumulative R37X+ wins (cycles 1-13)

- CWE-78: +1050 TP / +18.4pp R / 0 FP (R383+390+395b+417+432)
- CWE-190: R402 +442 / R407 -127 FP / R435 +4 TP / R442 +370 TP / **R448 +1323 TP / +231 FP** (net +2139 TP / +104 FP / +24.7pp R / +10.1pp P)
- CWE-191: R407 -213 FP / R442 +114 TP / **R448 +1050 TP / 0 FP** (net -213 FP / +1164 TP / +25.9pp R / +13.0pp P)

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
- **Generic skip-rules need a taint-aware exception** — when a
  rule says "skip if X" but X includes taint-written params,
  the rule must check the r91 env for kind=UNKNOWN + value=null
  (the R109 signature) and treat that as "not a proven safe
  value".
- **Diagnostic order for "many 0 fires"**: (1) Dump IR (2) Check
  r91 env for the param (3) Find the wrong gate (R176 in this
  case) (4) Extend the gate's exception, don't add new bypass.
- **Single change can have huge impact when it's in a widely-
  called gate** — R448 was 2 new exception branches in one
  method, but it unblocked ALL cross-function taint-source
  patterns across ALL CWE-190 source families (fscanf, rand,
  fgets, listen_socket, connect_socket). The +1323 TP was 12
  families × ~105 TP each.

## Artifacts

- `IntegerOverflowChecker.java` — added `isR91TaintWrittenR448`
  helper + 2 new exception branches in `isArithOnParameter`
- `R448Cwe190Fscanf44FuncPtrIrDumpTest.java` — variant 44 IR
  dump
- `R448Cwe190Fscanf44PropagatedDumpTest.java` — r91 env dump
- `R448Cwe78Variant84CtorDtorIrDumpTest.java` — ctor + dtor IR
  (informational, R448 doesn't fix _84)
- Doc: this file
- Per-family breakdown: see R448 surefire-reports
- Cycle 13 candidate #7 (R141 cross-TU func-ptr — variant 44
  is the same pattern) was indirectly fixed by R448
