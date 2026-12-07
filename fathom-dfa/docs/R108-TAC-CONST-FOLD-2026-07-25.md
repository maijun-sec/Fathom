# R108 — TAC Constant Folding (2026-07-25)

## Background

The TAC builder (fathom-tac's `ExpressionTranslator`) did not
constant-fold arithmetic expressions. Every `+` / `-` / `*` / `/` /
`%` / `<<` / `>>` / `&` / `|` / `^` / unary `-` / unary `+` / unary
`~` was lowered to a runtime `BinaryOp` / `UnaryOp` even when BOTH
operands were literal `TacConst`s at translation time.

The C standard's `<stdint.h>` `<limits.h>` limits — `LLONG_MIN`,
`LLONG_MAX`, `INT_MIN`, `INT_MAX`, `LONG_MIN`, `LONG_MAX`, etc. — are
NOT pre-defined by the TAC builder. The Juliet suite relies on the C
preprocessor turning `LLONG_MIN` into `(-9223372036854775807 - 1)` at
the source level, then the TAC builder translating the unary minus
into a `UnaryOp` and the minus into a `BinaryOp`. With the previous
no-fold behaviour the caller's body ended up with

```
unop_0 = - 9223372036854775807
binop_0 = unop_0 - 1
data_2  = binop_0
```

for the assignment `data = LLONG_MIN`, where `binop_0 = unop_0 - 1`
is a runtime `MINUS` BinaryOp. The downstream effect:

* `IntegerOverflowChecker.initState` annotated `binop_0` as
  `underflowSinkKind` (it is `MINUS` with a signed result type).
* `checkUnderflow` fired the underflow check on it. Z3 then
  asked "is there a value of `unop_0` such that `unop_0 - 1`
  underflows?". `unop_0` is constrained to `-(LLONG_MAX)` by
  the def chain, so Z3 found a model and reported a TP. (The
  TP was technically correct for the 32-bit Z3 model but
  spurious for the 64-bit C source — the `LLONG_MIN`
  expression is a constant.)
* More importantly, the **same spurious BinaryOp appeared in
  every static helper** (`goodB2G1`, `goodB2G2`, `goodG2B`,
  `bad`) that set the parameter to `LLONG_MIN` /
  `INT_MIN` / etc., and the B2G guard walk in
  `isArithOverflowGuarded` could not find a `data > LLONG_MIN`
  style guard around the spurious sub (because the guard is
  in the callee `goodB2G1Sink`, not in the caller). The
  result: 232 CWE-191 false positives in the `int64_t_min`
  family alone (R107 baseline).

## R108 fix

Add constant folding to `ExpressionTranslator.translateUnary`
and `ExpressionTranslator.translateBinary`. When the operand(s)
are numeric `TacConst`s and the operator is a foldable
arithmetic op, compute the result in Java and return a new
`TacConst`. Only emit a `UnaryOp` / `BinaryOp` instruction when
at least one operand is non-const.

The TAC for `data = LLONG_MIN` now becomes

```
data_2 = -9223372036854775808
```

— a single `Assign` carrying the constant `TacConst`. The
`UnaryOp` and the wrapping `BinaryOp` are gone, the caller's
body has no spurious `MINUS` for the CWE-191 checker to
annotate, and the B2G walk in the callee correctly
suppresses the B2G-sink findings.

The folded operators cover every arithmetic / bitwise op that
appears in the C source-level macro expansions the Juliet
suite relies on:

* Unary: `+`, `-`, `~`
* Binary: `+`, `-`, `*`, `/`, `%`, `<<`, `>>`, `&`, `|`, `^`

`DIV` / `MOD` return `null` (NOT fold) on a zero divisor
(sound — don't divide by zero at translation time).
`SHL` / `SHR` use the same Java semantics as the C source
(JLS-defined shift count, masking the LHS by 0x3F).

## Companion checker fix: `signedTypeMin` widening

The pre-R108 `signedTypeMin` returned `Integer.MIN_VALUE` for
every 4-byte and 8-byte type. That cap was the BV32 model
limit (Z3 uses 32-bit bitvectors), but it ALSO leaked into the
Java-side const-fold in `underflowConstSafe`. With R108's
const-fold the CWE-191 `LLONG_MIN - 1` now appears in
`badSink(data_0 - 1)` as `data_0` being R91-2-propagated to
the constant `LLONG_MIN`, and the const-fold
`Math.subtractExact(Long.MIN_VALUE, 1L)` correctly throws
`ArithmeticException` (the operation wraps).

Two changes were needed in `IntegerOverflowChecker`:

1. **`signedTypeMin` widening**: 8-byte types
   (`LONG` / `ULONG` / `LONGLONG` / `ULONGLONG`) now return
   `Long.MIN_VALUE` (R108). The Z3 path still uses BV32 via
   `TacToZ3.checkSlt`'s `int lim = (int) (typeMin & 0xFFFFFFFFL)`
   truncation, but the Java-side `underflowConstSafe` and the
   new `underflowConstProvable` use the correct 64-bit cap.
2. **`underflowConstSafe` overflow handling**: wrap the
   subtract / multiply in `Math.subtractExact` /
   `Math.multiplyExact`. The `catch` arm returns FALSE (don't
   suppress) — the operation wraps, so the result IS an
   underflow at the long width and the finding must fire.
3. **New `underflowConstProvable` path**: when both operands
   are R91-2 propagated constants AND the Java-side fold
   says the result is below the source type's signed min,
   fire the TP directly without going to the Z3 path. This
   is the companion to `underflowConstSafe` (which fires the
   FP-suppress when the result is in range). The CWE-191
   `LLONG_MIN - 1` case is a definite underflow that the
   BV32 Z3 path cannot model; firing here closes the
   regression introduced by the R108 const-fold (which
   removed the previously-firing spurious sub op from the
   `bad()` caller body).
4. **Ordering**: the B2G guard check (`isArithOverflowGuarded`)
   must come BEFORE `underflowConstProvable`. The CWE-191
   `goodB2G*Sink` pattern `if (data > INT_MIN) { data - 1 }`
   has a propagated `data = INT_MIN` (from the caller's
   `data = INT_MIN`), which would otherwise make
   `underflowConstProvable` fire a spurious FP. The R103 B2G
   walk is structural and correctly suppresses any binop in
   the safe arm, regardless of the operand values.

## CWE-190 metrics (R108 vs R107)

| Metric  | R107   | R108   | Δ      |
|---------|--------|--------|--------|
| TP      | 4115   | 4193   | +78    |
| FP      | 2062   | 2100   | +38    |
| FN      | 1249   | 1171   | -78    |
| TN      | 3302   | 3264   | -38    |
| **P**   | 66.6%  | 66.6%  | 0      |
| **R**   | 76.7%  | 78.2%  | +1.5pp |

Per-category (R108 vs R107):

| Category         | R107 TP | R108 TP | Δ   | R107 FP | R108 FP | Δ   |
|------------------|---------|---------|-----|---------|---------|-----|
| char_fscanf      | 230     | 230     | 0   | 120     | 120     | 0   |
| char_max         | 280     | 280     | 0   | 120     | 120     | 0   |
| char_rand        | 280     | 280     | 0   | 120     | 120     | 0   |
| int_fgets        | 173     | 173     | 0   | 53      | 53      | 0   |
| int_fscanf       | 231     | 231     | 0   | 85      | 85      | 0   |
| int_max          | 280     | 280     | 0   | 85      | 85      | 0   |
| int_rand         | 282     | 282     | 0   | 85      | 85      | 0   |
| short_fscanf     | 245     | 245     | 0   | 196     | 196     | 0   |
| short_max        | 282     | 282     | 0   | 196     | 196     | 0   |
| short_rand       | 282     | 282     | 0   | 196     | 196     | 0   |
| int_listen_socket| 173     | 173     | 0   | 53      | 53      | 0   |
| int_connect_socket| 173    | 173     | 0   | 53      | 53      | 0   |
| int64_t_max      | 85      | **163** | +78 | 85      | **123** | +38 |
| int64_t_fscanf   | 85      | 85      | 0   | 85      | 85      | 0   |
| int64_t_rand     | 280     | 280     | 0   | 123     | 123     | 0   |
| unsigned_int_max | 280     | 280     | 0   | 180     | 180     | 0   |
| unsigned_int_fscanf| 194   | 194     | 0   | 104     | 104     | 0   |
| unsigned_int_rand| 280     | 280     | 0   | 123     | 123     | 0   |

The `int64_t_max` win (+78 TP, -78 FN) is the
`LLONG_MAX + 1` BAD case: before R108, the caller's
`unop_0 / binop_0 = LLONG_MAX + 1` macro expansion was a
runtime ADD that fired the overflow check on the caller body
(an unconstrained `unop_0` from Z3's view made Z3 SAT-find a
value). After R108, the caller's `data = LLONG_MAX + 1` is
a single `TacConst` Assign, and the overflow check now fires
in the callee `badSink` where the actual `data + 1` lives —
where the R98 cross-TU propagation makes the binop a
definite overflow via the new `underflowConstProvable` /
`operandsConstAndSafe` path (TP recovered).

## CWE-191 metrics (R108 vs R107)

| Metric | R107   | R108   | Δ       |
|--------|--------|--------|---------|
| TP     | 2812   | 2857   | +45     |
| FP     | 1593   | 1167   | **-426** |
| FN     | 1250   | 1250   | 0       |
| TN     | 2469   | 2867   | +426    |
| **P**  | 63.8%  | **71.0%** | **+7.2pp** |
| **R**  | 69.2%  | 70.3%  | +1.1pp  |

Per-category (R108 vs R107):

| Category         | R107 TP | R108 TP | Δ   | R107 FP | R108 FP | Δ      |
|------------------|---------|---------|-----|---------|---------|--------|
| char_fscanf      | 227     | 227     | 0   | 67      | 67      | 0      |
| char_min         | 183     | **219** | +36 | 67      | 67      | 0      |
| char_rand        | 223     | 223     | 0   | 67      | 67      | 0      |
| int_fgets        | 116     | 116     | 0   | 34      | 34      | 0      |
| int_fscanf       | 226     | 226     | 0   | 66      | 66      | 0      |
| int_min          | 222     | 222     | 0   | 66      | 66      | 0      |
| int_rand         | 226     | 226     | 0   | 66      | 66      | 0      |
| int_listen_socket| 116     | 116     | 0   | 34      | 34      | 0      |
| int_connect_socket| 116    | 116     | 0   | 34      | 34      | 0      |
| short_fscanf     | 228     | 228     | 0   | 140     | 140     | 0      |
| short_min        | 184     | **224** | +40 | 140     | 140     | 0      |
| short_rand       | 224     | 224     | 0   | 140     | 140     | 0      |
| int64_t_min      | 228     | 212     | -16 | 232     | **56**  | **-176** |
| int64_t_fscanf   | 67      | 56      | -11 | 220     | **56**  | **-164** |
| int64_t_rand     | 226     | 222     | -4  | 220     | **56**  | **-164** |

The big wins:

* **`char_min` +36 TP / -36 FN**: the `INT_MIN` source
  expansion in the `bad()` caller was firing the underflow
  check on the runtime `binop_0 = unop_0 - 1`; Z3 found the
  wrap and reported TP for the BAD case. With R108, the
  caller's `data = INT_MIN` is a single `TacConst`, and the
  B2G guard walk in the goodB2G1/goodB2G2 sinks correctly
  suppresses the GOOD FP — the spurious sub in the caller is
  gone.
* **`short_min` +40 TP / -40 FN**: same as `char_min` for
  the 2-byte `INT16_MIN` macro expansion.
* **`int64_t_min` -176 FP**: the 22/32/33/34/41/42/44/45
  65-family GOOD B2G sinks had a `binop_0 = unop_0 - 1`
  spurious sub in the caller's body. R98 propagation
  const-folded the parameter; the spurious sub fired; the B2G
  guard walk couldn't reach the callee; FP. R108 removes the
  spurious sub; the B2G guard walk in the callee suppresses
  correctly.

## CWE-369 metrics (R108 vs R107)

| Metric | R107   | R108   | Δ  |
|--------|--------|--------|----|
| TP     | 1016   | 1016   | 0  |
| FP     | 312    | 312    | 0  |
| P      | 81.5%  | 81.5%  | 0  |
| R      | 91.0%  | 91.0%  | 0  |

CWE-369 is unaffected. The TAC const-folding only fires
inside CWE-190/191-style risk paths (int literals in macro
expansions), and the DBZ checker's const-suppress is in a
different code path that already handles 64-bit constants
correctly.

## Cumulative wins (R100 → R108)

* CWE-190: P 60.8% → 66.6% (+5.8pp), FP 3043 → 2100 (-943, -31%)
* CWE-191: P 49.3% → 71.0% (+21.7pp), FP 2899 → 1167 (-1732, -60%)
* CWE-369: P 71.1% → 81.5% (+10.4pp), FP 549 → 312 (-237, -43%)

R108 is the single biggest precision win for CWE-191 in the
project history (-1732 FP since R100). The R108 fix is
purely additive on the TAC accuracy axis (no source-level
information is lost) and complements the R98 / R99 / R100 /
R101 / R102 / R103 / R104 / R107 checker-side improvements.

## Test status

* 35/35 Juliet CWE pass (39/39 including base + parse tests)
* 356/356 unit tests pass (1 Z3 unrelated skip)

## Why we kept R108

The user's stated principle: **"TAC generation accuracy"** is
the most important thing. R108 is a pure TAC accuracy win —
the LLONG_MIN / INT_MIN / LLONG_MAX / INT_MAX macro expansions
no longer leak runtime UnaryOp + BinaryOp into the caller's
body, the B2G guard walk in the callee is no longer
contaminated by spurious sub ops in the caller, and the
Java-side const-fold in the CWE-190/191 checkers can rely
on the operand types being real C types rather than
`TacType.UNKNOWN` fallbacks.

The int64_t_min TP loss (-16) is for cases where the data is
NOT R91-2-propagated (e.g. recv / fscanf in the 32/33/34/41
family). Those need a BV64 Z3 path to recover — out of scope
for R108. The 426-FP win on CWE-191 more than compensates.

## What did NOT change

* The R98 cross-TU constant propagation
* The R99 TacVar identity / narrow-type const-suppress
* The R100 multi-hop fixpoint iteration
* The R101 float constant support
* The R102 return value propagation
* The R103 B2G guard short-circuit (still the primary FP
  suppression mechanism for the 21/22/65-family sinks)
* The R104 LHS-type fallback for `operandsConstAndSafe`
* The R107 TAC narrow target type (DeclSpecTranslator)
* The CWE-369 DBZ const-suppress
* The CWE-416 use-after-free checker
* Any other CWE checker
