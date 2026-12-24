# R43 — OOB memcpy `size == bound` false-positive suppression

Date: 2026-07-19

## Symptom

Cwe124 (Buffer Underwrite) Juliet: TP 252, FP 252 (50% precision).
Per-file output: every `char_alloca_memcpy_*` / `memmove_*` family
file shows `->goodG2B` (or `goodG2B1,goodG2B2`).

The canonical pattern is:

```c
char * dataBuffer = (char *)ALLOCA(100*sizeof(char));
char * data = dataBuffer;            // GOOD
memcpy(data, source, 100*sizeof(char));
data[100-1] = '\0';
```

vs the bad case which is identical except `data = dataBuffer - 8`.

The OOB checker's `checkCallSize` for `memcpy`/`memmove`/
`strncpy` fired whenever `concreteSize >= bound`. With
`concreteSize = 100` and `bound = 100` (data → dataBuffer[100]),
the comparison `100 >= 100` was TRUE — and the same fire
hit the bad case (where the actual underwrite is also detected
separately by `checkPointerArithmetic` on the `data[100-1] = '\0'`
Store, via the `info.totalOffset < 0` check).

## Fix

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`

```java
// before
if (concreteSize >= bound) { ... }
// after
if (concreteSize > bound) { ... }
```

Strict `>` keeps the TP from the `checkPointerArithmetic` Store
path (the `data[100-1] = '\0'` with negative `info.totalOffset` —
that fire is semantically correct for the underwrite family) and
zeros the FP from the memcpy path on the goodG2B case (100
== 100 is "just fits" — no OOB).

The strcpy/strcat path is left as `>=` because strcpy writes
`strlenBound + 1` bytes (the +1 for the NUL terminator), so
`strlenBound == bound` is a true OOB. memcpy writes exactly
`concreteSize` bytes — no +1.

## Expected impact

Cwe124: FP 252 → 0 (the memcpy case). TP preserved (252 via
the Store check).

Other CWEs that share the same `memcpy` pattern:
Cwe121, Cwe122, Cwe127 may also see a small FP drop
(matching the `>=` → `>` change applies to all memcpy
call sites).

## Status (preliminary)

Cwe124 partial at line 423 of the running R43 log: TP 252
FP 252 — unchanged in the partial view (the Cwe124 result
print is from the r42b cached surefire-reports because R43
is still running). Cwe121 partial at line 5294: TP 1275
FP 475 (R42b: TP 1277 FP 553) — small win (−2 TP, −78 FP).
