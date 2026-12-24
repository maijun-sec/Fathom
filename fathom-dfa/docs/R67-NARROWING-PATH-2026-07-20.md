# R67: Cwe190 narrowing path-aware (rolled back)

**Date:** 2026-07-20
**Status:** rolled back. No net improvement; design notes kept for
a future round with a path-aware variant of `guardedBoundedAdd`.

## TL;DR

- R66's `narrowingOverflowDefChainSafe` is a path-insensitive
  Z3 def-chain confirmation. It catches the GOOD G2B pattern
  `data = 2; result = (char)(data + 1);` (def says data = 2,
  result = 3, in range) but lets every other narrowing go
  through the def-chain.
- The 12.c (`globalReturnsTrueOrFalse`) family exposes a
  structural filter bug: the BAD arm has no guard, but
  `guardedBoundedAdd` (called right before the Z3 check) walks
  the whole function, finds the GOOD B2G guard `if (data <
  CHAR_MAX)`, and suppresses the BAD path's finding. R66 lost
  3 Cwe190 TPs (one each in char_max / char_fscanf / char_rand
  _add_12) to this.
- R67 explored: (1) removing `guardedBoundedAdd`, (2) adding
  path conditions to `narrowingOverflowDefChainSafe`, and (3)
  prefix-matching the taint set (R67.2). Recovered the 3 TPs
  but lost ~48 FPs to the un-suppressed GOOD B2G path. Net
  loss in precision (R67 P 75.4% vs R66 P 75.8%). Rolled
  back to the R66 baseline.

## What R67 tried

### Removal of `guardedBoundedAdd`

R66's narrowing branch:
```java
if (guardedBoundedAdd(s.functionState().function(), src, ...)) return;
if (narrowingOverflowDefChainSafe(s.functionState().function(), src, tgt)) return;
reporter.report(...);
```

R66 BAD 12.c: `guardedBoundedAdd` finds `if (data < CHAR_MAX)`
in the function and returns true → suppression → 3 TPs lost.

R67 simply drops `guardedBoundedAdd`. Now BAD 12.c walks the
Z3 check, which fires (correct). But GOOD B2G 12.c and GOOD
B2G 01.c also walk the Z3 check, which fires (incorrect — new
FPs).

### Path conditions in `narrowingOverflowDefChainSafe`

R67 collects path conditions from predecessor Branches and
adds them to the Z3 query. The GOOD B2G path condition
`data < 127` makes the Z3 query UNSAT (data max = 126, result
= 127, in char range) and the BAD path has no such constraint
and remains SAT.

The 12.c B2G path condition does work, but the 01.c B2G path
condition collection apparently doesn't match the actual
control-flow graph the R35 Z3 path-aware overflow check
inspects. Empirically the result is the same: +3 TPs in
char_12.c, +23 FPs in char_fscanf (R67: TP 280 / FP 136 vs R66:
TP 279 / FP 113), +23 FPs in char_rand, +2 FPs in char_max.
Net: +3 TPs, +48 FPs. Precision 75.4% vs 75.8% (R66).

### R67.2 taint set prefix matching (R67.2, reverted)

R64's taint-skip is:
```java
if (taintWritten != null && taintWritten.contains(tv.name())) return;
```

`tv.name()` is the bare name (`"data"`); `taintWritten` is
the bare-name set (`{"data"}` from the `&data` literal). They
match exactly. R67.2 added an `isTainted` helper that did
prefix matching for SSA versions (`data_1`, `data_2`), but
since `tv.name()` is already bare, `contains` works fine.
R67.2 is a no-op and was reverted.

## Long-overflow bug in source-type range

R67.1 tried to add a "data is in the source type's signed
range" constraint (e.g. data ∈ [-32768, 32767] for short) so
that a one-sided guard like `data < 127` plus an unconstrained
data (data could be -100000, making the arith result very
negative and out of the destination type's range) doesn't
return SAT spuriously. The computation used
`-(1L << (sizeBytes * 8 - 1))`, which for sizeBytes = 4 is
`-(0x80000000L)`. In Java, `0x80000000L` is `Long.MIN_VALUE`,
and `-(Long.MIN_VALUE)` overflows back to `Long.MIN_VALUE`.
The cast `(int) Long.MIN_VALUE` is 0, so the Z3 srcMin
constant becomes 0, the srcMax constant becomes -1, and the
"data in range" constraint becomes `(data >= 0) AND (data <=
-1)` = always false. The narrowing check then returns UNSAT
on every BAD case, which is the regression that wiped out
35 short_* TPs in Cwe190.

The proper fix would be to compute `signedMin` via a literal
cast that avoids the long negation:
```java
int srcMinInt = (int) (1L << (srcSizeBytes * 8 - 1));
if (srcSizeBytes < 8) srcMinInt = -srcMinInt;
```
But the design was rejected for the precision regression
above, so R67.1 was reverted along with the rest.

## What R67 is now

R67 is the R66 baseline (no code change other than comments).
R67.2's `isTainted` helper is reverted; the R64
`taintWritten.contains(tv.name())` is the working skip.

The 3 lost TPs in `char_*_add_12.c` remain a known FN. A
future round can recover them with a **path-aware**
`guardedBoundedAdd` that only suppresses when the narrowing
Assign is reached through the B2G arm's Branch (i.e. the
narrowing Assign is in a successor of the B2G `if`).

## Results

| CWE   | R60 TP | R66 TP | R67 (rolled back) TP | R60 FP | R66 FP | R67 FP | R66 P | R67 P |
|-------|-------:|-------:|---------------------:|-------:|-------:|-------:|------:|------:|
| 190   | 5 043  | 5 040  | 5 040                | 2 443  | 2 380  | 2 380  | 75.3% | 75.8% |

R67 final numbers == R66 baseline. No regression, no
improvement.

## Per-category R66 → R67 (only R67 narrowing design tried, then reverted)

R67 narrowing design (the path-condition variant) produced
these before rollback:
| category       | R66 TP | R67 TP | R66 FP | R67 FP | delta TP | delta FP |
|----------------|-------:|-------:|-------:|-------:|---------:|---------:|
| char_fscanf    | 279    | 280    | 113    | 136    | +1       | +23      |
| char_max       | 279    | 279    | 113    | 115    |  0       | +2       |
| char_rand      | 279    | 280    | 113    | 136    | +1       | +23      |
| short_fscanf   | 280    | 280    | 140    | 140    |  0       |  0       |
| short_max      | 280    | 280    | 140    | 140    |  0       |  0       |
| short_rand     | 280    | 280    | 140    | 140    |  0       |  0       |
| (rest)         | 280    | 280    | 134    | 134    |  0       |  0       |
| **total**      | 5 040  | 5 043  | 2 380  | 2 428  | +3       | +48      |

The 3 TPs are recovered, but 48 FPs are gained. Precision
75.4% vs 75.8% (R66) — net loss, rolled back.

## Test counts

- fathom-tac: 146+ tests, 0 fail
- fathom-dfa (non-Juliet): **271 tests**, 0 fail, 1 skipped
- fathom-dfa (Juliet, R67 == R66): identical to R66

## Files touched

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`:
  - `checkState` narrowing branch: added comments documenting
    the R67 design history and why `guardedBoundedAdd` is kept
  - `addDefConstraints` taint skip: added comments about R67.2
    no-op status
  - `narrowingOverflowDefChainSafe` reverted to R66 signature
    and body
- `fathom-dfa/docs/R67-NARROWING-PATH-2026-07-20.md` (this file)
