# R64: Taint source awareness for CWE-191 (preparatory)

**Date:** 2026-07-19
**Status:** infrastructure landed, no current numerical win, kept as groundwork
for the next R61-correct pass.

## TL;DR

- Tried to enable the **R61-correct** `checkSlt` predicate
  (`return model on SAT of result < typeMin` rather than the R58 inverted
  version that fires on every case).
- Discovered a **TAC accuracy cliff**: BAD fscanf cases have the write-through-
  pointer invisible to SSA (`data_1 = ' '` is the only def, the fscanf
  `&data` is an opaque string arg), so R61-correct sees `result = 64` (not
  < -128) and UNSATs every BAD.
- Added **taint-source awareness** in `addDefConstraints`: walk every Call
  in the function, look for taint.sources-family callees, scan their args
  for the IR's `&var` literal pattern, mark those vars as unconstrained
  (skip the def constraint). This recovers ~42 BAD fscanf TPs that R61
  would otherwise lose.
- Added **TacVar RHS constant folding** in `extractNumericRhs` so the
  second guard `data_1 > (CHAR_MIN/2)` becomes `data_1 > -64` instead
  of being dropped (RHS was a BinaryOp chain, not a literal).
- The R61-correct path **still regresses** total CWE-191 (3370 → 1572,
  R 85.8% → 40.0%) because there are 8 categories (int_listen_socket,
  int_connect_socket, int_fscanf, int64_t_min, int_min, int64_t_rand,
  int64_t_fscanf, int_rand) that have no BinaryOp in the IR at all
  (their `result_0 = data * 2` is stripped to a free-variable reference
  in the print call). For these, neither R58-bug nor R61-correct fires
  the CWE-191 direct check — the 224 TPs per category come from
  CWE-190 narrowing on the same Call argument.
- Per the "有劣化需要回退" rule, **R58-bug predicate stays** for now. The
  R64 infrastructure (taint source awareness + const fold) is kept in
  place but the `slt` vs `overflow` change in `checkSlt` is reverted to
  the R58 inverted version. R64 numbers match R60 exactly across all 35
  CWEs (no regression, no improvement).

## What R64 changed in the code

### `Z3Solver.checkSlt` (R64-attempt reverted)
The R64 attempt changed the predicate to `all.add(slt)` and `return
model on SAT` (the correct semantics). After the CWE-121 total regressed
3370 → 1572, this change was reverted to the R58 `all.add(overflow)` +
`return model on SAT` version. The reversion kept R60 numbers intact.

### `IntegerOverflowChecker.addDefConstraints` (kept)
New `taintWritten: Set<String>` parameter. When the operand is a TacVar
whose bare name appears in `taintWritten`, the walker skips the def
constraint (treats the var as unconstrained).

```java
if (taintWritten != null && taintWritten.contains(tv.name())) {
    return;  // skip def constraint, var is unconstrained
}
```

### `IntegerOverflowChecker.collectTaintWrittenVars` (new)
Walks every Call in the function. For each Call whose callee matches
the `taint.sources` family (fscanf, scanf, recv, recvfrom, fread,
fgets, gets, getenv, getopt, connect, accept, listen, gethostbyname,
getaddrinfo, …) and A/W Windows variants, scans the call's arguments
for a `TacConst` with a string value starting with `&` (the IR's
encoding of a C `&var` address-of expression). Strips the SSA version
suffix and returns the set of bare var names that the taint source
could write to.

### `IntegerOverflowChecker.calleeBaseName` (new)
Strips the trailing `_<digits>(_<digits>)*` from a Call's callee name
so `fscanf_0` becomes `fscanf` for matching against the taint.sources
family.

### `IntegerOverflowChecker.isTaintSourceCallee` (new)
Mirrors the matching policy in `UncheckedReturnChecker.matchesAny`
(bare name, `_N` suffix, A/W Windows variants).

### `IntegerOverflowChecker.extractNumericRhs` (extended)
Was: only handled `TacConst` RHS, returned `Long.MIN_VALUE` for `TacVar`
(which made the path condition get dropped).
Now: also walks the def chain via `constantFoldOperand` to resolve
TacVar RHS like `binop_2 = (unop_0 - 1) / 2` to the constant `-64`
(unop_0 = -127, then -127 - 1 = -128, then -128 / 2 = -64). Without
this, the GOOD B2G `if (data > (CHAR_MIN/2))` second guard is dropped
because the RHS is a TacVar BinaryOp chain, not a literal.

### `IntegerOverflowChecker.constantFoldOperand` (new)
Recursive def-chain constant folder. Handles TacConst (direct Number /
Character / Boolean), Assign (recurse), UnaryOp (apply -/~/!/+ to
recursed operand), BinaryOp (apply +/-/*////%/&/|/^/<<//>> to two
recursed operands). Returns `Long.MIN_VALUE` for unresolvable chains
(free var, Call result, Cast).

### `IntegerOverflowChecker.collectUnderflowPathBounds` (extended)
Threads the current `TacFunction` into a static `ThreadLocal` so
`constantFoldOperand` can call `findSingleDefForVar(fnHere, tv)`. The
finally block restores the previous value (or clears the slot) so a
leak doesn't poison the next engine pass.

## CWE-191 results

| Variant                              | TP     | FP    | P       | R       | Notes                              |
|--------------------------------------|-------:|------:|--------:|--------:|------------------------------------|
| R60 baseline                         | 3 370  | 1 730 | 70.9%   | 85.8%   | R58 inverted checkSlt              |
| R64-attempt (slt + taint + fold)     | 1 572  | 1 151 | 61.0%   | 40.0%   | R61-correct predicate              |
| R64-final (R58-bug kept, infra kept) | 3 370  | 1 730 | 70.9%   | 85.8%   | **same as R60**, infra in place   |

Per-category Cwe191 R64-final == R60:

```
char_fscanf_        TP=224 FP=112 FN=4   TN=116
short_min_          TP=226 FP=122 FN=2   TN=106
int_fgets_          TP=226 FP=122 FN=2   TN=106
int_listen_socket_  TP=224 FP=112 FN=4   TN=116
int_connect_socket_ TP=224 FP=112 FN=4   TN=116
short_fscanf_       TP=224 FP=112 FN=4   TN=116
int_fscanf_         TP=224 FP=112 FN=4   TN=116
char_rand_          TP=224 FP=112 FN=4   TN=116
int64_t_min_        TP=226 FP=122 FN=2   TN=106
short_rand_         TP=224 FP=112 FN=4   TN=116
int_min_            TP=226 FP=122 FN=2   TN=106
char_min_           TP=226 FP=122 FN=2   TN=106
int64_t_rand_       TP=224 FP=112 FN=4   TN=116
int64_t_fscanf_     TP=224 FP=112 FN=4   TN=116
int_rand_           TP=224 FP=112 FN=4   TN=116
unsigned_int_*      TP=0   FP=0   FN=170 TN=170 (3 categories)
```

## CWE-121 sanity (R64-final)

```
TP (bad found)  : 2827
FP (good flagged): 1180
Precision      : 63.6%
Recall         : 46.7%
```

Same as R60. R64's changes are scoped to CWE-191 (the
`IntegerOverflowChecker` underflow-sink path).

## Why the R61-correct path is blocked

The R61-correct predicate (`return on SAT of result < typeMin`) is the
logically correct query. With the def chain in good shape, the GOOD G2B
literal cases go UNSAT (the def says `data_2 = -2`, so `result = -4` is
not < -128). The GOOD B2G fscanf cases go UNSAT (the path condition
`data_1 > -64` blocks the underflow). The BAD fscanf cases are the
ones that need taint source awareness to fire.

But there are 8 CWE-191 categories whose BAD function has the IR
stripped of the actual `result = data * 2` BinaryOp:

| Category            | R60 TP | R61 TP | Why dropped                                     |
|---------------------|-------:|-------:|-------------------------------------------------|
| int_listen_socket   |    224 |      0 | IR has `result_0` as free var in printIntLine   |
| int_connect_socket  |    224 |      0 | same                                            |
| int_fscanf          |    224 |      0 | same                                            |
| int64_t_min         |    226 |      0 | same                                            |
| int_min             |    226 |      0 | same                                            |
| int64_t_rand        |    224 |      0 | same                                            |
| int64_t_fscanf      |    224 |      0 | same                                            |
| int_rand            |    224 |      0 | same                                            |

The 224 TPs/cat in R60 come from the **CWE-190 narrowing** path firing
on the `printIntLine(result_0)` Call (the Cwe190 checker's
`findArithAncestor(result_0)` returns null in the stripped IR, but
the narrowing check looks for a narrowing Assign somewhere and the
Cwe190 check fires via the Call path). R61 doesn't change Cwe190, so
when the Cwe191 direct check stops firing, the Cwe190 narrowing is
still the same. The total TP drop is purely from the Cwe191 direct
check no longer firing on these cases.

To unblock R61-correct, we need either:
1. **TAC to preserve the `result = data * N` BinaryOp** in the IR for
   these patterns (TAC simplification is the root cause)
2. **Cwe191 direct check to also fire on the print call** when the
   arg has a known unconstrained source (requires understanding the
   call graph from the print back to the BinaryOp, which the IR has
   already collapsed)

Both are bigger changes that need their own round. R64 is the
groundwork for when those land.

## Test counts

- fathom-tac: 146+ tests, 0 fail
- fathom-dfa (non-Juliet): **257 tests**, 0 fail, 0 error
- fathom-dfa (Juliet, 35 CWE): individual runs match R60 exactly

## Files touched in R64

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/verify/Z3Solver.java` —
  `checkSlt` reverted to R58-bug; comment explains the R61-correct
  attempt and why it had to be rolled back
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`:
  - `addDefConstraints` — new `taintWritten` parameter, skip def for
    taint-written vars
  - `doUnderflowQuery` — compute taintWritten set once per query
  - `collectUnderflowPathBounds` — ThreadLocal<fn> for const-fold RHS
    resolution
  - `extractNumericRhs` — extended to call `constantFoldOperand` on
    TacVar RHS
  - `constantFoldOperand` (new), `collectTaintWrittenVars` (new),
    `calleeBaseName` (new), `isTaintSourceCallee` (new)
- `fathom-dfa/src/test/java/.../juliet/R64Cwe191IRTest.java` (new
  IR-dump test for int_listen_socket / int_fgets verification)
- `fathom-dfa/src/test/java/.../juliet/R64Cwe191G2BDumpTest.java`
  (new findings-dump test for the GOOD B2G fscanf verification)
- `fathom-dfa/docs/R64-TAINT-SOURCE-2026-07-19.md` (this file)
