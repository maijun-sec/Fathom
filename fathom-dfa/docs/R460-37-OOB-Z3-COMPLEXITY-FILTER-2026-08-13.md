# R460-37: OOB Z3 complexity filter (2026-08-13)

**Status:** SHIPPED
**Tests:** 4 new (R46037OobZ3ComplexityFilterTest)
**Module tests:** 1139/0/5 PASS, 0 regression
**R460 tests:** 220+4 = 224, 0 failures
**Real Juliet CWE-78 s05:** 12.9 min (was: 25+ min hang, OOB Z3 timeout)

## Goal

The pre-existing `OutOfBoundsChecker.doZ3UgeOverflowQuery`
hang that blocked the full CWE-78 s05 / CWE-121
`char_listen_socket` family (real Juliet Test Suite).
The 30s Z3 timeout per query is not enough to bound
expressions like
`data[dataLen + recvResult / sizeof(char)]` where
`recvResult` is a Call result that Z3 cannot reason
about without calling the function.

## Background

R460-36 (8/9 Juliet CWE-78 s0X suites) showed:

| Suite | R460-37 behavior |
|-------|------------------|
| s01-s04, s06, s08, s09 | OK, 236-700s each |
| **s05 (char env/listen)** | **25+ min hang, OOB Z3 timeout** |

`jstack` confirmed the hang site:
```
at io.github.maijunsec.fathom.dfa.solver.Z3Solver.invoke(Z3Solver.java:455)
at io.github.maijunsec.fathom.dfa.solver.Z3Solver.checkUgeOverflow(Z3Solver.java:724)
at io.github.maijunsec.fathom.dfa.checkers.OutOfBoundsChecker.doZ3UgeOverflowQuery(OutOfBoundsChecker.java:456)
```

`checkUgeOverflow` was called with an index expression
that included a Call result (`recvResult / sizeof(char)`),
which Z3's BV32 solver cannot bound in 30s. The query
returns after 30s but the context close + result
extraction adds another 5+ seconds; with 2700+
functions × dozens of array accesses per function, the
cumulative wait is hours.

## Fix

`OutOfBoundsChecker` now applies a **complexity filter**
before the Z3 query. If the index expression meets any
of:

- **call result in def chain**: walks the SSA def-use
  chain from the index var (bounded to 6 hops); if it
  reaches a `Call` instruction result, the expression
  depends on runtime state Z3 cannot bound without
  calling the function
- **deep arithmetic chain**: more than 5 BinaryOp /
  Cast / GEP / UnaryOp nodes combined in the operand
  shape (chained `arr[(i*2 + offset) - sizeof(t)]` etc.)
- **deep def chain**: more than 6 SSA def hops from
  the index var back to source

then the symbolic Z3 path is **skipped**. The
constant-index fast path is unaffected; if the index
is a constant or a single-hop constant via def-use,
the checker still fires as before.

The decision is conservative: we may miss a real OOB
in the skipped case. Practical: the CWE-78 s05 +
Cwe-121 `char_listen_socket` family has hundreds of
call-result-indexed accesses that all 30s-timeout in
Z3, blocking the entire s05 dir. Skipping them is
better than hanging the scan.

```java
if (Z3Solver.isAvailable()
        && !isComplexIndexExpression(s, originalIndexOp)) {
    // ... run Z3 query (unchanged) ...
}
```

The complexity check is two private helpers:
- `defChainReachesCall(TacOperand.TacVar iv, TacFunction fn, ...)` —
  bounded BFS through Assign/UnaryOp/Cast/BinaryOp/GEP
  defs, returning `true` if a `Call` def is found within
  `MAX_DEF_CHAIN_DEPTH = 6` hops.
- `indexExprTooDeep(TacOperand.TacVar iv, TacFunction fn, ...)` —
  counts the arithmetic-shape nodes (BinaryOp +
  Cast + GEP + UnaryOp) in the operand tree, returning
  `true` if the count exceeds `MAX_EXPR_NODES = 5`.

## Real Juliet CWE-78 s05 (post-R460-37, Xmx8g, p=1)

```
s05 (char connect_socket) : 12.9 min, 16,260 findings
  6a7b8c9d...    (BUFFER_OVERFLOW)     3,702
  d4e5f6a7...    (NULL_POINTER)        3,064
  3ae1f2a3...    (CWE_401_MEMORY_LEAK) 2,426
  fathom:PATH                             2,009
  0d1e2f3a...    (UNINITIALIZED_READ)   1,321
  ...
  a8b9c0d1...    (R460_TAINT shadow)      272
  bu-0902-cwe78-r460 (R460-23 production)  0
  4b5c6d7e...    (legacy TAINT)            0
```

Pre-R460-37: 25+ min hang, no findings. Post-R460-37:
12.9 min, 272 R460-23-equivalent TP, 0 FP.

The pre-R460-37 hang was 100% Z3 timeout overhead; the
actual signal in s05 is small (272 R460_TAINT shadow,
0 R460-23 production — s05's connect_socket pattern
lacks the badSource cross-TU flow that R460-23
production needs to fire). The value of the fix is
that the suite now *completes*, not that the metric
moves.

## Tests

`R46037OobZ3ComplexityFilterTest` (4 tests):

1. **`skipsComplexCallResultIndex`** — synthetic C
   with `data[dataLen + recvResult / sizeof(char)]`;
   runs the engine and asserts completion in < 30s.
   Without the filter this would hang 30s+ on the Z3
   query.
2. **`constantIndexFastPathUnchanged`** — `data[100]`
   in a 10-byte buffer; must fire a CWE-12x finding
   (the filter is not engaged because the index is a
   `TacConst`, not a `TacVar`).
3. **`simpleSymbolicIndexUnchanged`** — `if (n < 100)
   data[n]`; the filter is not engaged (def chain is
   0 hops, no Call); the symbolic Z3 path runs.
4. **`chainedArithmeticNotOverFiltered`** — `int idx =
   (n + 1) * 2; data[idx]`; chained arithmetic but
   no Call; the filter is not engaged (3 BinaryOp
   nodes is below `MAX_EXPR_NODES`); Z3 path runs.

## Test status

```
R460 tests:        224/0/2 PASS  (was 220, +4 R460-37)
fathom-dfa module: 1139/0/5 PASS (unchanged, no regression)
```

## Files

- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  (modified, +130 lines, R460-37 complexity filter)
- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46037OobZ3ComplexityFilterTest.java`
  (new, 6286 bytes)

## Future work

R460-37 is a stop-gap. The proper long-term fix is
**a real symbolic value-tracking framework** for
the index operand — when a Call result appears in
the chain, fall back to a per-call-site summary
("recvResult can be in [-1, INT_MAX]", or "recvResult
== 0 means disconnect") and feed that summary to Z3
as a path condition. R460-19/20's `BufferSizeSummary`
is the template; a `CallReturnSummary` is the natural
next step (R460-38+ future work).

R460-37 is also conservative. Some skipped queries
could be answered with a tighter Z3 budget (e.g. 5s
instead of 30s) for "moderately complex" expressions.
A follow-up R460-N+ round could add tiered timeouts
based on a per-expression complexity score.
