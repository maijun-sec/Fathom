# R47 — OOB symbolic-size strict `>` (mirror of R43)

Date: 2026-07-19

## Symptom

R43 (memcpy `>=` → `>` for the concrete-size path) and
R46 (sizeof(char) `4` → `1` for the
`100*sizeof(char)` constant fold) together fixed the
canonical Cwe-121/122/124/126/127 goodG2B pattern
in theory. In practice the Cwe-124 Juliet category was
still at TP 294 / FP 294 after R46 because the
`checkCallSize` for the memcpy call falls through to
the **symbolic-size** path (the memcpy's third arg is
a TacVar `binop_5 = 100*1`, not a TacConst), and that
path used `upperBound >= bound`:

```java
long upperBound = upperBoundForSymbolicSize(...);
if (upperBound > 0 && upperBound >= bound) { ... }
```

`upperBoundForSymbolicSize` walks the `100*1` BinaryOp
and folds to 100 (K * upperBoundForStringExpr(X));
`upperBoundForStringExpr` returns 0 (no strlen bound
on a non-string-literal), so the result is 100. The
check then evaluates `100 >= 100` → TRUE → fire (FP).

## Fix

`fathom-dfa/src/main/java/io/github/maijunsec/fathom\dfa\checkers/OutOfBoundsChecker.java`

Changed the symbolic-size check to strict `>`,
mirroring R43's concrete-size change:

```java
// before
if (upperBound > 0 && upperBound >= bound) { ... }
// after
if (upperBound > 0 && upperBound > bound) { ... }
```

The TP count is preserved by the
`checkPointerArithmetic` Store path on the
underwrite family (`data = dataBuffer - 8; data[100-1]
= '\0'`), which catches the negative-offset write via
`info.totalOffset < 0` independently of the
memcpy-size check.

## Status (preliminary)

The `Cwe124R46DebugTest` for
`CWE124_Buffer_Underwrite__char_alloca_memcpy_01.c`
went from 1 SUSPICIOUS_PATH on goodG2B (R46) to 0
findings (R47) after the strict `>`. 268 non-Juliet
unit tests pass. The full Juliet run is in progress.
