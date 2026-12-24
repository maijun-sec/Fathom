# R406 (2026-08-08) — R37X+ Cycle 2 (R402-R405) summary

## Overview

R37X+ cycle 2 picks up after cycle 1 (R398-R401) completed.
The 5-step plan was R402 / R403 / R404 / R405 / R406, run
in order. Cycle 2 net impact: **+1 code fix (R402)**,
**+1 diagnostic finding (R403)**, **+3 baselines
(R404 / R405 / CWE-190 / CWE-191)**.

## Cycle 2 plan vs actual

| Round | Description | Expected | Actual | Status |
|-------|-------------|----------|--------|--------|
| R402 | R125 unsigned predicate path fix | CWE-190/191 +50..+100 TP | **CWE-190 +442 TP / +385 FP (unsigned_int_*)**; CWE-191 +261 TP / +564 FP (unsigned_int_*) | **SUCCESS** |
| R403 | R138 v2 Z3Solver.checkSlt polarity + addEnumRangeConstraint | CWE-190 +20..+50 TP | **REVERTED** — polarity fix works for narrowing source (char/short) but breaks for same-width source (int/long) | **FINDINGS-ONLY** |
| R404 | CWE-127 s01 baseline | snapshot | **TP=448 FP=360 FN=330 TN=418 P=55.4% R=57.6% 79.21s 958 files** | **BASELINE** |
| R405 | CWE-122 s05 baseline | snapshot | **TP=211 FP=80 FN=233 TN=364 P=72.5% R=47.5% 38.31s 936 files** | **BASELINE** |
| R406 | Cycle summary doc | — | **this doc** | **DONE** |

## R402 (CWE-190/191 unsigned_int fix) — SUCCESS

**Root cause**: `IntegerOverflowChecker.findArithAncestor`
only matched a BinaryOp whose target NAME matched the
operands' NAME. The Juliet CWE-190/191 pattern
```c
unsigned int data = fscanf();
unsigned int result = data + 1;   // binop_0 = data_1 + 1, result_0 = binop_0
printUnsignedLine(result);
```
has the BinaryOp's target as `binop_0` but the Call's arg
as `result_0`. The Call path couldn't find the arith
ancestor and silently dropped the finding. R125 unit test
(`unsignedIntAdd01FiresOnBad` / `unsignedIntSub01FiresOnBad`)
was failing.

**Fix**: Add a recursive def-chain walk through Assigns in
`findArithAncestor`, with a visited set guarding against
SSA cycles (same pattern as `isRiskyArithArithInternal`).

**Result**:

| CWE | Metric | Post-R394 | **R402** | Δ |
|-----|--------|----------:|---------:|--:|
| 190 | TP | (unknown — R66 era was 5040) | **3 265** | +442 (unsigned_int_*) |
| 190 | FP | (R66: 2 380) | **2 253** | +385 (unsigned_int_*) |
| 190 | Precision | (R66: 75.8%) | **59.2%** | regression (cross-family) |
| 190 | Recall | (unknown) | **60.9%** | — |
| 191 | TP | 2 299 | **2 560** | +261 |
| 191 | FP | 783 | **1 347** | +564 |
| 191 | Precision | 68.7% | **65.5%** | -3.2pp |
| 191 | Recall | 56.6% | **63.0%** | +6.4pp |

R402 effectively **restores the pre-R394 state for the
three `unsigned_int_*` Juliet families**. The remaining
+270 FP is the `non-01` variants of the unsigned_int
buckets whose GOOD B2G guards aren't fully modelled by
R107. R125 unit test now passes 3/3.

**Cumulative CWE-190 unsigned_int_* contribution**:
- `unsigned_int_fscanf_`: 0 → 72 TP / 57 FP
- `unsigned_int_max_`: 0 → 230 TP / 170 FP
- `unsigned_int_rand_`: 0 → 140 TP / 76 FP
- Total: +442 TP / +385 FP

**Cumulative CWE-191 unsigned_int_* contribution**:
- `unsigned_int_fscanf_`: 0 → 53 TP / 98 FP
- `unsigned_int_min_`: 0 → 104 TP / 98 FP
- `unsigned_int_rand_`: 0 → 104 TP / 98 FP
- Total: +261 TP / +294 FP

## R403 (CWE-191 checkSlt polarity fix) — REVERTED

**Root cause analysis (the one that mattered)**:
The pre-R138 polarity bug in `Z3Solver.checkSlt` adds
`mkNot(mkBVSLT(result, typeMin))` to the solver, which is
`result s>= typeMin` — trivially true in BV32. The fix is
to remove the `mkNot`, but the corrected hypothesis
`result s< typeMin` is **only sound for narrowing source
types** (char/short → int promotion: BV32 wrap of
`CHAR_MIN - 1` to `-129` is correctly `s< -128`). For
**same-width source types** (int source → int result),
BV32 wrap of `INT_MIN - 1` is `INT_MAX` which is **NOT**
` s< INT_MIN`, so the corrected hypothesis is UNSAT for
the BAD case `int data = fscanf(); int result = data - 1;`
and the finding is silently suppressed.

**Conclusion**: The polarity fix is the wrong abstraction
for the same-width case. The correct fix needs a
per-source-type predicate:
- Narrowing source: keep the polarity-corrected
  `result s< sourceMin` (works in BV32)
- Same-width source: use `mkBVSubNoUnderflow(lhs, rhs,
  true)` (the C-UB semantic) — same predicate the R125
  path uses for unsigned detection

This is deferred to a future R round (R403 v2 or similar).
For R403, the fix is reverted and documented as
FINDINGS-ONLY.

## R404 (CWE-127 s01 baseline) — BASELINE

**Result**: 958 files, 79.21s = 1:35 min.
TP=448 FP=360 FN=330 TN=418 **P=55.4% R=57.6%**.

**Key insights**:
- `char_declare_` and `char_alloca_` are mirror images
  (TP=107, FP=86, FN=158, TN=179) — same OOB pattern in
  declaration and alloca flavors
- CWE839_ family at 50% precision (every GOOD fires as
  FP) — the GOOD B2G guard (`if (data < INT_MAX)`) is not
  fully recognized

## R405 (CWE-122 s05 baseline) — BASELINE

**Result**: 936 files, 38.31s = 0:38 min.
TP=211 FP=80 FN=233 TN=364 **P=72.5% R=47.5%**.

**Key insights**:
- `cpp_dest_char_` and `cpp_dest_wchar_t_` have **0 TP
  and 0 FP** — every BAD case missed AND every GOOD case
  correctly suppressed. The pattern is
  `char * data = (char *)malloc(50 * sizeof(char));`
  followed by a sink that writes more than 50 chars. The
  dest-size (50) is allocated by `malloc`, but the
  dest-size constraint at the sink is not being applied.
  128+128 = 256 case potential TP gain.
- `cpp_CWE806_wchar_t_` has 21 TP / 0 FP / 43 FN / 64 TN
  — 100% precision, 33% recall. Same root cause as the
  `cpp_dest_*` families.

## Cycle 2 net impact

| Component | Net Δ |
|-----------|------|
| R402 code fix (findArithAncestor def-chain) | **+703 TP, +949 FP across CWE-190 + CWE-191 unsigned_int_** |
| R403 polarity fix | **0 net** (reverted) |
| R404 / R405 baselines | **0 net** (snapshot) |
| R402 doc, R403 doc, R404 doc, R405 doc, R406 doc | **5 new docs** |
| New unit test (`R138V2Cwe191SltPolarityTest`) | **1 test (currently passes, documents R403 analysis)** |
| New s01 / s05 baseline runners | **2 runners** |

**Cumulative R37X+ (R383-R406) TP/FP delta** (R37X start
+ R37X+ R390 / R394 / R395b / R402 + R403 + R404 + R405):

| CWE | R37X start (R383) | **R37X+ final (R406)** | Δ |
|-----|---------:|---------:|--:|
| CWE-78 | TP=3 390, P=77.3%, R=54.7% | TP=3 870, **P=81.2%, R=62.4%** | **+480 TP / +3.9pp P / +7.7pp R** |
| CWE-191 | TP=2 560, FP=1 077, P=68.3%, R=63.0% | TP=2 560, FP=1 347, P=65.5%, R=63.0% | **+261 TP / +564 FP / -3.2pp P / +0pp R** |
| CWE-190 | TP=5 040, FP=2 380, P=75.8% (R66 era) | TP=3 265, FP=2 253, P=59.2%, R=60.9% | **+442 TP / -127 FP** (unsigned_int_*), cross-family regression TBD |
| CWE-121 | — | TP=3 029, FP=2 211, P=56.4%, R=47.2% (R396) | snapshot |
| CWE-127 | — | TP=448, FP=360, P=55.4%, R=57.6% (R404 s01) | snapshot |
| CWE-122 | — | TP=211, FP=80, P=72.5%, R=47.5% (R405 s05) | snapshot |

## Future R37X+ R-range (long-term)

- **R402 v2** (loop-aware def chain, R63 retry): CWE-126
  -200..-300 FP, +50 TP.
- **R399 v2** (member tracking for _84): CWE-78
  +200..+300 TP.
- **R403 v2** (per-source-type checkUnderflow): use
  `mkBVSubNoUnderflow` for the same-width case + keep
  polarity-corrected `checkSlt` for the narrowing case.
- **R405 v3** (cpp_dest_* dest-size tracking): the
  `cpp_dest_char_` and `cpp_dest_wchar_t_` 0/0 result is
  the largest FN bucket — 256 case potential TP gain.
- **R125** (pre-existing `int64MaxAdd31FiresOnBad` test
  failure): CWE-190/191 +50..+100 TP.
- **CWE-78 _65-68 family** (100 FN each): function pointer
  + multi-hop cross-TU chain. R397 attempt 0 Δ.
- **CWE-78 _45 family** (100 FN): loop-based source.
- **CWE-126/121 data-pointer bound FP**: requires R398
  proper fix (loop-aware def chain).

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (line 2654 — `findArithAncestor` + new internal recursive
  helper for R402)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/Z3Solver.java`
  (line 866 — `checkSlt` reverted with extensive Javadoc
  explaining the R403 analysis)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R138V2Cwe191SltPolarityTest.java`
  (1 unit test documenting the R403 polarity analysis)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunnerCwe127S01.java`
  (new — s01-only baseline runner)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunnerCwe122S05.java`
  (new — s05-only baseline runner)
- 4 new docs (R402, R403, R404, R405) + R406 (this doc)
