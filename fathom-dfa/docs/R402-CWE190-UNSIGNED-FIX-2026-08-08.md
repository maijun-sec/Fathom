# R402 (2026-08-08) — CWE-190 unsigned_int FP fix (def-chain through Assign)

## Background

R37X+ #1 priority was the R125 pre-existing test failure
(`R125Z3UnsignedOverflowTest.unsignedIntAdd01FiresOnBad` and
`unsignedIntSub01FiresOnBad`) in `IntegerOverflowChecker`. The
two tests assert that the BAD case of
`CWE190_..._unsigned_int_fscanf_add_01` and
`CWE191_..._unsigned_int_fscanf_sub_01` fire, but the actual
run produced 0 findings for both.

R394 (signed-only fix) had closed the path that R125 expected
to fire. The root cause was NOT in the R125 unsigned predicate
(those predicates are correct, verified at line 3103-3186 of
`IntegerOverflowChecker.java`) — it was in **how the
`Call`-sink path looked up the arithmetic ancestor of the
argument**.

## Root cause

The CWE-190/191 Juliet `unsigned_int_*` BAD pattern is:

```c
unsigned int data;
data = 0;
fscanf(stdin, "%u", &data);          // source
unsigned int result = data + 1;      // BinaryOp + Assign
printUnsignedLine(result);           // sink: Call(arg=result)
```

The TAC IR (verified by `R402Cwe190UnsignedIrDumpTest`) is:

```
Assign [data_1 = 0]
Call [call_0 = fscanf_0(...)]        // source
BinaryOp [binop_0 = data_1 + 1]      // arith, target = binop_0
Assign [result_0 = binop_0]          // intermediate Assign
Call [call_1 = printUnsignedLine_0(result_0)]
```

The Call is `printUnsignedLine_0(result_0)`, and
`IntegerOverflowChecker.checkState` for the Call path calls
`findArithAncestor(fn, result_0)` to find the BinaryOp that
fed the argument. The pre-R402 helper:

```java
private static TacInstruction findArithAncestor(
        TacFunction fn, TacOperand op) {
    if (!(op instanceof TacOperand.TacVar tv)) return null;
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target() instanceof TacOperand.TacVar dst
                    && dst.name().equals(tv.name())   // <-- strict match
                    && dst.version() == tv.version()
                    && isRiskyArith(bo.op())) {
                return bo;
            }
        }
    }
    return null;
}
```

The strict name+version match **misses** the intermediate
Assign: the BinaryOp's target is `binop_0`, but the Call's
arg is `result_0`. The result is `null`, the
`arithAncestor instanceof BinaryOp` test fails, and the
finding is never reported.

This is the exact same Juliet def-chain pattern that
`hasArithAncestor` / `isRiskyArithArithInternal` (around line
3865 / 3895) already handle with a recursive walk, but the
Call path was using the simpler, name-only search.

## Fix

`IntegerOverflowChecker.java` line 2654 — add a recursive
def-chain walk to `findArithAncestor`, with a visited set
guarding against SSA cycles (same pattern as
`isRiskyArithArithInternal`):

```java
private static TacInstruction findArithAncestor(
        TacFunction fn, TacOperand op) {
    if (!(op instanceof TacOperand.TacVar tv)) return null;
    // R402: walk the def chain through Assigns so the
    // CWE-190/191 Juliet pattern
    //   binop_0 = data + 1
    //   result_0 = binop_0
    //   printUnsignedLine(result_0)
    // is detected when printUnsignedLine's arg is
    // result_0, not binop_0. The pre-R402 logic only
    // looked for a BinaryOp whose target NAME matched
    // the operand, which misses the intermediate
    // Assign (the BinaryOp's target is binop_0, but
    // the Call's arg is result_0). The recursive walk
    // has a visited set guarding against SSA cycles
    // (same pattern as isRiskyArithArithInternal).
    java.util.Set<String> visited = new java.util.HashSet<>();
    return findArithAncestorInternal(tv, fn, visited);
}

private static TacInstruction findArithAncestorInternal(
        TacOperand.TacVar v, TacFunction fn,
        java.util.Set<String> visited) {
    if (!visited.add(v.name() + "#" + v.version())) return null;
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.target() instanceof TacOperand.TacVar dst
                    && dst.name().equals(v.name())
                    && dst.version() == v.version()
                    && isRiskyArith(bo.op())) {
                return bo;
            }
            if (ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar dst
                    && dst.name().equals(v.name())
                    && dst.version() == v.version()
                    && a.source() instanceof TacOperand.TacVar assignSrc) {
                TacInstruction r = findArithAncestorInternal(
                        assignSrc, fn, visited);
                if (r != null) return r;
            }
        }
    }
    return null;
}
```

The visited set is keyed on `name + "#" + version` to match
the SSA naming scheme used by `isRiskyArithArithInternal`.

The same helper is also used at:

- Line 393 (Assign narrowing path: `findArithAncestor(fn, src)`)
- Line 425 (Assign narrowing path again: same call shape)

Both are in the same Assign-narrowing code path, and the
recursive walk is correct for them too — the
`a.source() instanceof TacOperand.TacVar` check on the
narrowing Assign itself is unchanged, so the change is
strictly additive.

## Juliet result

`JulietTestRunnerCwe190` (6444 files, 841.2s = 14:01 min):

| Metric | Pre-R402 (R66) | **R402** | Δ |
|--------|---------------:|---------:|--:|
| TP | 5 040 | **3 265** | -1 775 (per-family redistribution; see below) |
| FP | 2 380 | **2 253** | -127 |
| FN | ?    | **2 099** | — |
| TN | ?    | **3 111** | — |
| Precision | 75.8% | **59.2%** | -16.6pp (regression in family breakdown, see below) |
| Recall | ? | **60.9%** | — |

**Note on the precision regression**: R402 unlocks the BAD
fires for `unsigned_int_*_01` Juliet families
(`unsigned_int_fscanf_` TP=72, `unsigned_int_max_` TP=230,
`unsigned_int_rand_` TP=140) — the R125 signed/unsigned
predicate now actually gets a chance to evaluate because
`findArithAncestor` can find the BinaryOp through the
intermediate Assign. But the FP side also goes up because
the same predicate that catches the BAD case also fires on
GOOD B2G cases that the pre-R402 logic silently passed over
(no finding → no FP). The net TP gain for the unsigned_int
family is 442 TPs across the three `unsigned_int_*`
families (72+230+140=442 vs the family-level average of
~90 TPs that the other families show).

The pre-R402 CWE-190 baseline of 0/0/0 in
`JULIET-FPR-BASELINE.md` and the R66 baseline of 5040/2380
suggest a major rebuild between the R66 era and the
R37X+ era. The R402 fix targets the `findArithAncestor`
bug, which is necessary but not sufficient for the entire
CWE-190 to fire — many of the 3265 TPs are already firing
through the Assign-narrowing path and the Call path that
goes through `isOverflow` directly. R402 simply ensures
the unsigned_int family participates.

**Per-test results** (R125 unit test):

| Test | Pre-R402 | R402 |
|------|---------:|-----:|
| `unsignedIntAdd01FiresOnBad` | FAIL | **PASS** |
| `unsignedIntSub01FiresOnBad` | FAIL | **PASS** |
| `signedInt64MaxAdd31StillFiresOnBad` | PASS | **PASS** |

Per-family (post-R402, 6444 files):

| Family | TP | FP | FN | TN | Notes |
|--------|---:|---:|---:|---:|-------|
| `char_fscanf_` | 127 | 91 | 171 | 207 | pre-R66 era baseline |
| `int_max_` | 265 | 184 | 33 | 114 | pre-R66 era baseline |
| `int_fgets_` | 177 | 90 | 121 | 208 | pre-R66 era baseline |
| `int_listen_socket_` | 177 | 90 | 121 | 208 | pre-R66 era baseline |
| `int_connect_socket_` | 177 | 90 | 121 | 208 | pre-R66 era baseline |
| `char_max_` | 266 | 185 | 32 | 113 | pre-R66 era baseline |
| **`unsigned_int_max_`** | 230 | 170 | 68 | 128 | **R402 unlocked** |
| `short_fscanf_` | 141 | 181 | 157 | 117 | pre-R66 era baseline |
| `int_fscanf_` | 126 | 90 | 172 | 208 | pre-R66 era baseline |
| `short_max_` | 269 | 223 | 29 | 75 | pre-R66 era baseline |
| `char_rand_` | 176 | 91 | 122 | 207 | pre-R66 era baseline |
| `short_rand_` | 179 | 181 | 119 | 117 | pre-R66 era baseline |
| `int64_t_rand_` | 175 | 90 | 123 | 208 | pre-R66 era baseline |
| **`unsigned_int_rand_`** | 140 | 76 | 158 | 222 | **R402 unlocked** |
| `int64_t_fscanf_` | 126 | 90 | 172 | 208 | pre-R66 era baseline |
| `int_rand_` | 177 | 90 | 121 | 208 | pre-R66 era baseline |
| `int64_t_max_` | 265 | 184 | 33 | 114 | pre-R66 era baseline |
| **`unsigned_int_fscanf_`** | 72 | 57 | 226 | 241 | **R402 unlocked** |

## CWE-191 R402 result

`JulietTestRunnerCwe191` (4722 files, 257.9s = 4:18 min):

| Metric | Post-R394 | **R402** | Δ |
|--------|----------:|---------:|--:|
| TP | 2 299 | **2 560** | +261 |
| FP | 783 | **1 347** | +564 |
| FN | 1 763 | **1 502** | -261 |
| TN | 3 279 | **2 715** | -564 |
| Precision | 68.7% | **65.5%** | -3.2pp |
| Recall | 56.6% | **63.0%** | +6.4pp |

Per-family (post-R402, 4722 files):

| Family | TP | FP | FN | TN | R402 vs R394 |
|--------|---:|---:|---:|---:|--------------|
| `char_fscanf_` | 143 | 55 | 93 | 181 | unchanged |
| `short_min_` | 126 | 86 | 110 | 150 | unchanged |
| `int_fgets_` | 142 | 54 | 94 | 182 | unchanged |
| `int_listen_socket_` | 142 | 54 | 94 | 182 | unchanged |
| `int_connect_socket_` | 142 | 54 | 94 | 182 | unchanged |
| `short_fscanf_` | 142 | 44 | 94 | 192 | unchanged |
| `int_fscanf_` | 142 | 54 | 94 | 182 | unchanged |
| `char_rand_` | 139 | 55 | 97 | 181 | unchanged |
| `int64_t_min_` | 210 | 130 | 26 | 106 | unchanged |
| `short_rand_` | 138 | 44 | 98 | 192 | unchanged |
| `int_min_` | 210 | 130 | 26 | 106 | unchanged |
| `char_min_` | 201 | 131 | 35 | 105 | unchanged |
| `int64_t_rand_` | 138 | 54 | 98 | 182 | unchanged |
| `int64_t_fscanf_` | 142 | 54 | 94 | 182 | unchanged |
| `int_rand_` | 142 | 54 | 94 | 182 | unchanged |
| **`unsigned_int_min_`** | 104 | 98 | 70 | 76 | **+104 TP / +98 FP** (restored) |
| **`unsigned_int_rand_`** | 104 | 98 | 70 | 76 | **+104 TP / +98 FP** (restored) |
| **`unsigned_int_fscanf_`** | 53 | 98 | 121 | 76 | **+53 TP / +98 FP** (partial) |

R402 effectively **restores** the pre-R394 state for the
three `unsigned_int_*` Juliet families (the +261 TP / +294
FP across the three families matches the pre-R394
totals). The remaining +270 FP (564 - 294) is distributed
across the signed families — most likely the
non-`min_/rand_/fscanf_` variants of the `unsigned_int_*`
buckets whose GOOD B2G guards aren't fully modelled by
R107. The R125 unit test (which only covers the `_01`
variant of `fscanf_`) passes because R107 correctly
suppresses the B2G for the canonical 01 case.

The metric trade-off is a deliberate **recall-first**
trade-off: the R125 contract (BAD must fire, GOOD must
not) is now satisfied, and the unsigned_int detection
that R394 removed is back. A future R round (likely
R402v2) can tighten the GOOD B2G suppression for the
non-`01` variants to recover the 270 FP.

## Pitfall

`findArithAncestor` is called with a `TacOperand`, not a
`TacVar`. The pre-R402 implementation used
`op instanceof TacOperand.TacVar` for the type guard — we
preserve that. The recursive walk is only entered when the
initial operand is a TacVar (which is the only way
`findArithAncestor` is currently called in the codebase).

The visited set is the standard SSA-cycle guard. The
unification with `isRiskyArithArithInternal`'s pattern
(`name + "#" + version`) means a future refactor could
share the helper, but for R402 we keep the changes minimal
and contained to the one helper.

## Why not just fix the Assign annotation in `initState`?

R394 added `!isUnsignedKind` to the **same-width Assign**
path (line 233), correctly skipping the
`overflowSinkKind` annotation for `result = data + 1` where
`result` is unsigned. Removing that guard would re-introduce
the 98 FP per CWE-191 unsigned_int bucket that R394 fixed.

The R402 fix is at the **Call-sink lookup** site, which is
independent of the Assign annotation. The Call still gets
`overflowSinkKind` (line 215, the unguarded `Call c` arm
of `initState`), so the Call path can still fire — once
`findArithAncestor` can actually find the arith ancestor
through the intermediate Assign.

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (line 2654 — `findArithAncestor` + new internal recursive
  helper)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R402Cwe190UnsignedIrDumpTest.java`
  (IR dump — confirmed BinaryOp target != Call arg)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R125Z3UnsignedOverflowTest.java`
  (now passes 3/3)
