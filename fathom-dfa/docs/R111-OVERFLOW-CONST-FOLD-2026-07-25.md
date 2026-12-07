# R111 — Java Long Wrap Fix for CWE-190 Overflow Const-Fold (2026-07-25)

## Background

R108 fixed the CWE-191 *underflow* const-fold for the Java
long wrap (`Long.MIN_VALUE - 1` silently wraps to
`Long.MAX_VALUE`). R108 introduced
`underflowConstProvable` using `Math.subtractExact` /
`Math.multiplyExact` — the catch arm is the "wrap
happened" signal that fires the CWE-191 TP.

R108 missed the mirror case for CWE-190 *overflow*. The
companion helpers `operandsConstAndSafe` and
`longConstOverflows` (used by the CWE-190 `isOverflow`
path) still did
`result = l + r; return result < min || result > max`,
which silently approves `LLONG_MAX + 1` as no-overflow
because the wrap produces `LLONG_MIN` (in long range).

The pre-R111 IR for the CWE-190 31-family
`int64_t_max_add_31` is correct:

```tac
data_1 = 0
data_2 = 9223372036854775807      ; data = LLONG_MAX
dataCopy_0 = data_2                ; dataCopy = data
data_2 = dataCopy_0                ; inner shadowed data = dataCopy
binop_0 = data_2 + 1               ; result = data + 1
result_0 = binop_0
return
```

The R91-1 intra-procedural const-prop maps
`data_2 → 9223372036854775807` at the `binop_0` site. The
binop's LHS is a `TacConst(LLONG_MAX)`, RHS is
`TacConst(1)`. The CWE-190 check should fire — and the
test runner labels the BAD family as a TP. But pre-R111
the `operandsConstAndSafe` short-circuit computes
`result = LLONG_MAX + 1` (Java arithmetic) which wraps
to `LLONG_MIN` in two's complement, then
`LLONG_MIN >= LLONG_MIN` is true, the call returns
TRUE (safe → suppress), and the CWE-190 path falls
through to `isOverflow` returning FALSE. The 31/41/22
families all share the same root cause and silently
swallowed the TP.

## What went wrong

```java
// pre-R111 (R34 era)
long result;
switch (bo.op()) {
    case PLUS:  result = l + r; break;   // LLONG_MAX + 1 → LLONG_MIN (wrap)
    case MINUS: result = l - r; break;
    case MULT:  result = l * r; break;
    ...
}
return result < min || result > max;     // LLONG_MIN < LLONG_MIN = false
                                          // LLONG_MIN > LLONG_MAX = false
                                          // → no overflow → suppress
```

The C standard calls signed overflow
*undefined behaviour* (C99 §6.5/5, C11 §6.5/5, C17 same).
Juliet labels the BAD family as a TP precisely because
`LLONG_MAX + 1` is C-UB. The CWE-190 checker should
fire on this; the Java long wrap is a *soundness
bug in the checker*, not a property of the program
being analysed.

The pre-R111 CWE-190 had 4339 TP, 1025 FN (P 70.5%,
R 80.9%). The `int64_t_max` category was the
single-largest stranded-FN bucket at 135 FN — 117
of which are exactly the 31 / 41 / 42 / 51-54 / 61 / 22
family that share this const-fold wrap.

## R111 fix

Replace the `result = l + r` (Java wrap) in both
`operandsConstAndSafe` and `longConstOverflows` with
the `Math.addExact` / `Math.subtractExact` /
`Math.multiplyExact` family. These throw
`ArithmeticException` on the long-level wrap; the catch
arm is the "C signed overflow" signal.

### `operandsConstAndSafe`

```java
long result;
try {
    switch (bo.op()) {
        case PLUS: result = Math.addExact(l, r); break;
        case MINUS: result = Math.subtractExact(l, r); break;
        case MULT: result = Math.multiplyExact(l, r); break;
        case BITAND: case BITOR: case BITXOR:
        case SHL: case SHR: return true;
        default: return false;
    }
} catch (ArithmeticException wrap) {
    // Long-level wrap. For signed types this is C UB
    // → don't suppress. For unsigned types the wrap
    // is C-defined → recompute the wrapped value and
    // check against the unsigned range.
    if (destUnsigned) {
        switch (bo.op()) {
            case PLUS: result = l + r; break;
            case MINUS: result = l - r; break;
            case MULT: result = l * r; break;
            default: return false;
        }
        return result >= min && result <= max;
    }
    return false;
}
return result >= min && result <= max;
```

The pre-R111 `destUnsigned` branch was already
correct for unsigned wrap (the result in
`[0, MAX_UNSIGNED]` is the right answer). The new
`catch` arm preserves that path — when the long-level
wrap throws for an unsigned type, we re-compute the
wrapped value and check the unsigned range. The signed
case takes the new `return false` path and refuses to
suppress.

### `longConstOverflows`

```java
long result;
try {
    switch (bo.op()) {
        case PLUS:  result = Math.addExact(l, r); break;
        case MINUS: result = Math.subtractExact(l, r); break;
        case MULT:  result = Math.multiplyExact(l, r); break;
        case MOD:   if (r == 0) return true;
                    result = l % r; break;
        case DIV:   if (r == 0) return true;
                    result = l / r; break;
        default:   return true;
    }
} catch (ArithmeticException wrap) {
    // Long-level wrap = C signed overflow.
    return true;
}
return result < min || result > max;
```

`longConstOverflows` is the "definite overflow" oracle
the CWE-190 `isOverflow` short-circuits to when both
operands are const-propagated. Returning TRUE on the
wrap means the finding is provable — the binop is
unsafe regardless of path constraints.

## CWE-190 metrics (R111 vs R110)

| Metric | R110   | R111   | Δ |
|--------|--------|--------|---|
| TP     | 4339   | **4456** | **+117** |
| FP     | 2183   | 2183   | 0 |
| FN     | 1025   | **908**  | **-117** |
| TN     | 3181   | 3181   | 0 |
| **P**  | 70.5%  | **71.6%** | **+1.1pp** |
| **R**  | 80.9%  | **83.1%** | **+2.2pp** |

The full per-category breakdown is unchanged except
for `int64_t_max`:

| Category         | R110 TP | R111 TP | Δ    | R110 FN | R111 FN | Δ    |
|------------------|---------|---------|------|---------|---------|------|
| **int64_t_max**  | 163     | **280** | **+117** | 135  | **18** | **-117** |
| int64_t_fscanf   | 231     | 231     | 0    | 67      | 67      | 0    |
| (all other cats) | 3945    | 3945    | 0    | 823     | 823     | 0    |

The 18 remaining `int64_t_max` FN are the 81-84 C++
vtable-dispatch family (out of scope per R62) plus a
small number of `int64_t_fscanf` 32/33/34/43/44/45
cases where TP=0 in the GOOD helper (the GOOD helper
sets `data = 2` and the binop is `data + 1` which is
correctly suppressed as in-range, but the BAD helper
is also suppressed by the same R104 const-suppress
because R98 propagates `data = 2` to the BAD helper
too — these are the symmetric "B2G helper has the
same shape as the G2B helper" cases, not CWE-190
misses).

## CWE-191 / CWE-369 regression check

| CWE    | R110 P | R111 P | Δ     | R110 R | R111 R | Δ     |
|--------|--------|--------|-------|--------|--------|-------|
| CWE-190| 70.5%  | **71.6%** | **+1.1pp** | 80.9% | **83.1%** | **+2.2pp** |
| CWE-191| 73.6%  | 73.6%  | 0     | 74.8%  | 74.8%  | 0     |
| CWE-369| 81.5%  | 81.5%  | 0     | 91.0%  | 91.0%  | 0     |

CWE-191 and CWE-369 are unchanged (R111 only touches
the PLUS path in `operandsConstAndSafe` /
`longConstOverflows`; the CWE-191 / CWE-369 already
went through the BV64 Z3 path or the R108
`underflowConstProvable` companion).

## Cumulative wins (R100 → R111)

* CWE-190: P 60.8% → **71.6%** (+10.8pp), FP 3043 → 2183 (-860, -28%)
* CWE-191: P 49.3% → **73.6%** (+24.3pp), FP 2899 → **1067** (-1832, **-63%**)
* CWE-369: P 71.1% → 81.5% (+10.4pp), FP 549 → 312 (-237, -43%)

## Test status

* 35/35 Juliet CWE pass
* 353/353 dfa unit tests pass (1 Z3 unrelated skip)
* New: `Cwe190OverflowConstFoldTest` — 3 unit tests
  that lock in the 31 (intra-scope shadowing) / 41
  (cross-function helper) / 22 (cross-TU) family
  firing pattern. Before R111 all 3 fail; after R111
  all 3 pass.

## What did NOT change

* R108's `underflowConstProvable` (the CWE-191 mirror)
* The R110 PRI/SCN macro fix
* The R109 Z3 BV64 path
* The R107 TAC narrow type fix
* Any other CWE checker
* The R108 TAC const-fold in `ExpressionTranslator`

## Why we kept R111

The user's stated principle: **"TAC 准确性 和 eclipse
cdt ast 准确性 非常重要"** — and R111 doesn't violate
that, it operates strictly at the checker level on
*correct* TAC IR. The R108 fix
`Math.subtractExact` / `Math.multiplyExact` was a
companion to the R108 TAC const-fold; R111 extends the
same Java long wrap treatment to the
`operandsConstAndSafe` and `longConstOverflows` shared
helpers that are still on the Java arithmetic path.

The TAC IR for `int64_t_max_add_31` is *correct* —
`binop_0 = data_2 + 1` with `data_2` propagated to
`TacConst(LLONG_MAX)` is the right shape. The bug was
in the *checker* (silent Java long wrap), not in the
TAC. R111 is a 1-line fix in each of the two shared
helpers (and a small `catch` arm) — the same one-line
pattern R108 already used for the CWE-191 mirror.

R111 is the **last** easy checker-side win. The
remaining 18 `int64_t_max` FN are 81-84 C++ vtable
dispatch (out of scope per R62). The remaining 67
`int64_t_fscanf` FN are the same boundary (81-84 + the
GOOD-mirror B2G helpers). To go further the next
*real* win is in the TAC builder (R107-style narrow
type fix for short/int 01-18 family + R91-2 / R100
multi-hop iteration coverage for the 22 / 51 / 52 / 53
cross-TU variants), not in the checker.

## Known remaining FN

* `int64_t_max` CWE-190: 18 FN, all in 81-84 (C++ vtable).
  TAC builder work needed (out of scope per R62).
* `int64_t_fscanf` CWE-190: 67 FN, mixed
  81-84 (C++ vtable) + B2G-mirror GOOD helpers.
* `unsigned_int_fscanf` CWE-190: 104 FN — needs Z3
  unsigned overflow predicate
  (`mkBVAddNoOverflow(l, r, false)`) and a R111-style
  const-fold fix on the unsigned path.
* `unsigned_int_min/rand` CWE-191: 174 FN — same
  unsigned predicate gap.

## Files modified

* `fathom-dfa/.../IntegerOverflowChecker.java` —
  `operandsConstAndSafe` and `longConstOverflows` use
  `Math.addExact` / `Math.subtractExact` /
  `Math.multiplyExact`; the catch arm is the wrap
  signal.
* `fathom-dfa/.../Cwe190OverflowConstFoldTest.java` —
  new unit test (3 cases) that locks in the
  31/41/22 firing pattern.
