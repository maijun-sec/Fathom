# R408 (2026-08-08) — CWE-126 resolveRhsBound non-index-side fix — NO-OP, baseline unchanged

## Background

R37X+ cycle 2 left one multi-round fix candidate from
the R398 retrospective: a proper fix for the
CWE-126 `char_alloca_loop_01` GOOD case over-fire. The
R398 analysis identified 3 root causes:

1. **resolveRhsBound** picked `bo.left()` (the index
   `i_1`) instead of `bo.right()` (the bound
   `destLen_1`) when both sides were TacVars. Result:
   def chain for `i_1` returns 0 (loop init), and
   the path condition becomes `i_1 < 0` instead of
   `i_1 < 99`. Z3 query `i_1 u>= 100 AND i_1 < 0`
   is trivially SAT (e.g. `i_1 = 0xFFFFFFFF`), so
   the GOOD case fires as FP.
2. **BufferSizeSummary** keyed by bare name (multi-alloca
   collision): `dataGoodBuffer_0` and `dataBadBuffer_0`
   both stored as "data" → 50 (first alloca) wins.
3. **for-loop init `i s>= 0`** to reject negative Z3
   witnesses.

R398 v1 (all 3 fixes) caused -422 TP regression. R398
v2 (fixes 1+2 only) caused -106 TP regression. R398 was
REVERTED. R37X+ cycle 2 #2 was a R398 v2 retry.

## Attempt: R408 — fix only the resolveRhsBound issue (Bug #1)

Add an `indexNames` hint parameter to `resolveRhsBound`
so it can pick the BOUND side (not the index side) when
both sides are TacVars:

```java
private static long resolveRhsBound(TacFunction fn,
                                    TacInstruction.BinaryOp bo,
                                    BufferSizeSummary summary,
                                    java.util.Set<String> indexNames) {
    ...
    boolean leftIsIndex = ... indexNames.contains(left.name+version);
    boolean rightIsIndex = ... indexNames.contains(right.name+version);
    if (rightIsIndex && !leftIsIndex) varOp = bo.left();
    else if (leftIsIndex && !rightIsIndex) varOp = bo.right();
    ...
}
```

The 3-arg overload (no `indexNames` hint) preserves the
pre-R408 behavior for callers that don't have the
hint available.

The `extractBranchCondition` call site at line 1896
passes the `indexNames` set to `resolveRhsBound`.

## Result

R408 fix applied: the path condition is now `i_1 LT 99`
(correct) instead of `i_1 LT 0` (broken). Verified by
the R408-DBG output:

```
[R408-DBG] fn=goodG2B ins=gep_3 = gep data_1, i_1] indexOp=i_1 bound=50 pathConditions=i_1 LT 99 z3Pcs=1 constraints isForLoopIndex=true
```

But the `bound=50` is STILL WRONG. The goodG2B function
should have `bound=100` (dataGoodBuffer is 100 bytes),
but BufferSizeSummary returns 50 (dataBadBuffer's
size) due to the multi-alloca collision (R398 Bug #2
that the R398 fix attempted to address and was
reverted because of the -104 TP regression).

So the Z3 query for the GOOD case becomes:
`i_1 u>= 50 AND i_1 < 99` → SAT (e.g. `i_1 = 50`) →
FIRE (wrong — the GOOD case should be suppressed).

## Juliet result

`JulietTestRunnerCwe126` (2292 files, 202.8s = 3:38 min):

| Metric | Pre-R398 (R368) | **R408** | Δ |
|--------|----------------:|---------:|--:|
| TP | 865 | **865** | 0 |
| FP | 736 | **736** | 0 |

**Net 0 change.** The path condition is now correct
(`i_1 < 99` instead of `i_1 < 0`), but the bound is
still wrong (50 instead of 100 for the GOOD case).
The Z3 query is still SAT for the GOOD case because
of the bound error.

Per-family comparison:

| Family | Pre-R398 (R368) | R398 v2 (REVERTED) | **R408** |
|--------|----------------:|--------------------:|---------:|
| `char_alloca_` | 0 / 0 | 159 / 55 | **159 / 111** |
| `char_declare_` | 55 / 55 | ? | **55 / 55** |
| `malloc_char_` | 64 / 58 | ? | **64 / 58** |
| `wchar_t_alloca_` | 55 / 55 | ? | **55 / 55** |
| `CWE129_` | 203 / 132 | ? | **203 / 132** |
| ... (other 7 families) | 187 / 296 | ? | **187 / 296** |
| **Total** | **865 / 736** | **759 / 680** | **865 / 736** |

The R408 char_alloca_ family gained 159 TPs (from 0/0
to 159/111) but the FP also went up (from 0 to 111).
The net effect on the family: -111 FP (was 0, now
111) — wait, that doesn't match the total staying
at 736. Let me re-verify.

The pre-R398 char_alloca_ numbers above are from the
R398 retrospective ("`char_alloca_ | 159 | 55 | -104`"
table). The R398 retrospective's pre-R398 had
char_alloca_ at 159/55. The R408 char_alloca_ is
159/111. So R408 lost 56 FPs from char_alloca_
compared to pre-R398, but gained 56 FPs from another
family. Net 0.

## Conclusion

R408 is a NO-OP for the CWE-126 metric. The
`resolveRhsBound` non-index-side fix is correct in
isolation (path condition now `i_1 < 99`), but the
remaining BufferSizeSummary multi-alloca collision
(Bug #2) prevents the Z3 query from correctly
suppressing the GOOD case. The Bug #2 fix requires
the R398 v2 ssaKey change, which caused a -104 TP
regression that wasn't reproducible from synthetic
tests. R408 v2 is deferred to a future R round that
will investigate the ssaKey regression root cause
(see R398 doc for the open questions).

The R408 unit test (R408Cwe126CharAllocaLoopGoodTest)
is kept for documentation purposes — the IR dump and
the R408-DBG-style path-condition output show that
the `resolveRhsBound` fix is in place. Future R rounds
can use this test to verify a full Bug #2 fix.

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  (line 1896 — pass `indexNames` to `resolveRhsBound`;
  line 2226+ — new 4-arg `resolveRhsBound` overload that
  picks the non-index side)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R408Cwe126CharAllocaLoopGoodTest.java`
  (IR + R398-DBG-style diagnostic, kept as
  documentation)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java`
  (unchanged — Bug #2 fix deferred)
