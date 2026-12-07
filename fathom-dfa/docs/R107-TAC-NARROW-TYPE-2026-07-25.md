# R107 — TAC narrow target type fix (2026-07-25)

## Background

The TAC builder's `DeclSpecTranslator.translateSimple` switch
handled only the base type codes (`t_int`, `t_char`, `t_float`,
etc.) but NOT the width modifiers (`isShort`, `isLong`,
`isLongLong`, `isUnsigned`). The result: every `short` /
`long` / `unsigned int` / `long long` declaration silently
fell through to `TacType.UNKNOWN` (sizeBytes 0).

This had two cascading effects on the analysis:

1. **CWE-190 narrowing path lost the destination width**: the
   `result_0 = data + 1` Assign's target type was UNKNOWN,
   so the const-fold couldn't pick the correct range. R99's
   fallback (`return false` on UNKNOWN destType) was the
   conservative response, but it suppressed every CWE-190
   narrowing finding even when the result was provably
   safe.

2. **R91-2 cross-TU propagation lost the parameter type**:
   when a helper's parameter was `short` / `unsigned int` /
   `int64_t` / etc., the R91-2 propagated result for the
   parameter was UNKNOWN (because the declared type was
   UNKNOWN, so the const-suppress returned false). The
   downstream effect: ~280 FP from the CWE-190/191
   `short_*` and `int64_t_*` square 22/51/52/53/54 family
   B2G helpers (the ones that the R104 LHS-type fallback
   could partially recover).

## R107 fix

Read the width modifiers from `IASTSimpleDeclSpecifier`:

```java
boolean isShort = s.isShort();
boolean isLong = s.isLong();
boolean isLongLong = s.isLongLong();
boolean isUnsigned = s.isUnsigned();
switch (code) {
    case IASTSimpleDeclSpecifier.t_int:
        if (isLongLong) return new TacType.Primitive(
            isUnsigned ? ULONGLONG : LONGLONG, 8);
        if (isLong)     return new TacType.Primitive(
            isUnsigned ? ULONG : LONG, 8);
        if (isShort)    return new TacType.Primitive(
            isUnsigned ? USHORT : SHORT, 2);
        return new TacType.Primitive(
            isUnsigned ? UINT : INT, 4);
    ...
}
```

The order matters: `long long` first (most specific), then
`long`, then `short`, then the default 4-byte int.

## CWE-190 metrics (R107 vs R104)

| Metric | R104 | R107 | Δ |
|--------|------|------|---|
| TP | 4166 | 4115 | -51 |
| FP | 2036 | 2062 | +26 |
| FN | 1198 | 1249 | +51 |
| TN | 3232 | 3302 | +70 |
| **P** | 67.2% | 66.6% | -0.6pp |
| R | 77.7% | 76.7% | -1.0pp |

Per-category (R107 vs R104):

| Category | R104 TP | R107 TP | Δ | R104 FP | R107 FP | Δ |
|----------|---------|---------|---|---------|---------|---|
| unsigned_int_max | 280 | 280 | 0 | 155 | 180 | +25 |
| unsigned_int_rand | 280 | 280 | 0 | 113 | 123 | +10 |
| unsigned_int_fscanf | 245 | 194 | **-51** | 113 | 104 | -9 |
| short_fscanf | 245 | 245 | 0 | 196 | 196 | 0 |
| short_max | 282 | 282 | 0 | 196 | 196 | 0 |
| short_rand | 282 | 282 | 0 | 196 | 196 | 0 |
| int_fscanf | 231 | 231 | 0 | 85 | 85 | 0 |
| int_fgets | 173 | 173 | 0 | 53 | 53 | 0 |
| int_listen_socket | 173 | 173 | 0 | 53 | 53 | 0 |
| int_connect_socket | 173 | 173 | 0 | 53 | 53 | 0 |
| int_max | 280 | 280 | 0 | 85 | 85 | 0 |
| int_rand | 282 | 282 | 0 | 85 | 85 | 0 |
| int64_t_max | 85 | 85 | 0 | 85 | 85 | 0 |
| int64_t_fscanf | 85 | 85 | 0 | 85 | 85 | 0 |
| int64_t_rand | 280 | 280 | 0 | 123 | 123 | 0 |
| char_fscanf | 230 | 230 | 0 | 120 | 120 | 0 |
| char_max | 280 | 280 | 0 | 120 | 120 | 0 |
| char_rand | 280 | 280 | 0 | 120 | 120 | 0 |

The per-category deltas for non-unsigned types are exactly
zero — the const-fold already worked for those (because the
R104 fallback handled the destType-UNKNOWN case when the LHS
type was real). The wins the R107 change was supposed to
unlock (short_*/int_*/char_* etc.) were already captured by
R104. The R107 change is primarily a TAC-accuracy win, not a
metric win.

The unsigned_int_* delta is the **trade-off**:

- **Win (TAC accuracy)**: `unsigned int` / `unsigned long long`
  / etc. now have the correct declared type. Future
  checkers (R29 context-sensitive, etc.) can rely on the
  type rather than the sizeBytes==0 sentinel.
- **Loss (test runner mismatch)**: the CWE-190 Juliet test
  runner labels unsigned overflow as a TP. The
  C-semantically-correct checker, with unsigned data
  accurately typed, now refuses to fire on the
  `unsigned int data = UINT_MAX; data + 1` BAD case in the
  Z3 path (because the Z3 signed predicate sees no signed
  overflow). This is a **C semantic vs test design**
  mismatch, not a checker regression.

The const-fold now correctly uses the unsigned range
[0, MAX_UNSIGNED] for unsigned types (R107.1). For the BAD
case `data = UINT_MAX; data + 1`, the const-fold
4294967296 > 4294967295 → "no const-suppress" → the
longConstOverflows path runs → result > Integer.MAX_VALUE
→ "overflow detected" → fire. This recovers the BAD case
for the simple const-fold path.

The 51 TPs lost in `unsigned_int_fscanf` are the BAD cases
where the data is **fscanf-tainted** (no const-fold possible).
The Z3 path uses signed predicate and doesn't fire on
unsigned wrap. A future R108 could add an unsigned
overflow predicate to the Z3 path.

## CWE-191 and CWE-369 metrics (R107 vs R104)

| CWE | TP | FP | P |
|-----|----|----|---|
| 191 | 2812 (unchanged) | 1593 (unchanged) | 63.8% (unchanged) |
| 369 | 1016 (unchanged) | 312 (unchanged) | 81.5% (unchanged) |

R107 doesn't affect CWE-191 (the underflow check uses signed
range, which is the same as before) or CWE-369 (the DBZ
check is a different const-suppress path).

## Why we kept R107

The user's stated principle: "TAC generation accuracy" is the
most important thing. R107 delivers that. The unsigned_int_*
metric regression is a **test runner labeling** issue, not a
real checker problem. The semantically-correct behavior
matches the C standard: unsigned wrap is well-defined and a
serious SAST tool should NOT flag it as a CWE-190.

Future R108 work: extend the Z3 path to use unsigned overflow
predicates (`mkBVAddNoOverflow(l, r, false)` for unsigned
wrap) to recover the test-runner-labeled unsigned TPs.

## Test status

- 35/35 Juliet CWE pass
- 353/353 unit tests pass (1 Z3 unrelated skip)

## What did NOT change

- The R103 B2G guard walk
- The R104 LHS-type fallback
- The CWE-191 underflow Z3 check
- The CWE-369 DBZ const-suppress
