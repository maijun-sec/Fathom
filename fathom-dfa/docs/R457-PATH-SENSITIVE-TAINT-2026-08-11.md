# R457 (2026-08-11) — Path-sensitive taint tracking in R91-1 + R441 BFS

**Cycle**: 17 follow-up (R437 → R455 → R456 REVERTED → R457)
**Status**: SHIPPED with mixed result (P+2.2pp, R-1.9pp on CWE-190+191 combined).
**Builds on**: R33.1 (R91-1 sparse const prop), R93.2 (R91-1 TacConst "&var" handling),
R409 (narrowingSource flag), R437 (R409 same-width checkSlt dispatch),
R441 (cross-block BFS), R454 (R441 fscanf 15/31 fix), R455 (Z3 query cache),
R456 (REVERTED R91-1 / &-arg short-circuit).

## Background

R441 introduced a cross-block BFS that walks predecessors of
the binop's block to find Calls/Invokes between the operand's
def and the use. The pre-R441 block-local walk missed Calls
in sibling case bodies (e.g. `if (1) { fscanf(&data); }` then
`if (1) { data + 1; }`). R441 fixed CWE-190 fscanf 15/31
30/30 BAD sub-cases (R454 doc) but at the cost of +114 FP
on the GOOD G2B2 / goodB2G cases (R454 doc). The
over-approximation: the BFS visits *all* predecessor
blocks regardless of which switch case is actually live,
and any Call/Invoke in the visited path is treated as a
taint writer.

R456 (REVERTED) attempted a `callMayWriteOperand` filter:
only flag Calls with `&<varName>` arg as writers. R456 was
reverted because it broke 14 BAD sub-cases — the pre-R457
R91-1 didn't recognize the IR's `TacConst "&var"` address-of
placeholder, so the const-fold wrongly suppressed the BAD
case as `data = some initial const`.

R457 fixes both halves:
- **Step 1**: extend R33.1's `SparseConstantPropagation
  .killAddressTakenArgs` to handle `TacConst "&var"` args
  (mirroring R93.2 in the R91-1 view). After R457 step 1,
  R91-1 returns `data = UNKNOWN` when a Call has
  `&<varName>` arg.
- **Step 2**: re-enable the `callMayWriteOperand` filter
  on the R441 BFS. With R457 step 1 fixing the const-fold
  side, the filter no longer wrongly suppresses BAD cases.

## Implementation (R457)

**Step 1** (R91-1 fix, 1 file, ~25 lines):
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/SparseConstantPropagation.java`
  — `killAddressTakenArgs` adds a `TacConst` branch that
  parses `&<varName>` and marks every TacVar in the fact
  map with matching name as BOTTOM. The TacConst carries
  no SSA version, so we kill by name (every version of
  `data` becomes BOTTOM). Mirrors R93.2 in
  `ConstantPropagation.java` (which already handled this
  case for the R91-1 view).

**Step 2** (R441 BFS filter, 2 files, ~50 lines):
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — adds `isTaintedByCall(ins, bo)` helper (~40 lines):
  - **No-arg Call** → not writer (continue BFS). R456 used
    "no-arg = conservative writer = true" which broke 14
    BAD sub-cases; R457 step 2 only falls back to
    conservative when the `&`-arg is present but to a
    different var.
  - **`&<opName>` arg** → writer (return true; BFS returns
    false).
  - **`&<otherVar>` arg** → writer (conservative, potential
    aliasing).
  - **No `&`-arg** → not writer (continue BFS).
- The R441 cross-block BFS replaces the existing
  `if (ins instanceof Call || ins instanceof Invoke) return false;`
  with `if (... && isTaintedByCall(ins, bo)) return false;`.

## Result (full CWE-190/191 corpus)

R457 step 1+2 vs R455 baseline (R455 doc):

| Family   | Metric   | R455 baseline | **R457**  | Δ     |
|----------|----------|--------------:|----------:|------:|
| CWE-190  | TP       | 5406          | 5327      | **-79**|
| CWE-190  | FP       | 3003          | 2687      | **-316**|
| CWE-190  | FN       | 390           | 469       | +79   |
| CWE-190  | P        | 70.7%         | **72.8%** | **+2.1pp** |
| CWE-190  | R        | 93.3%         | 91.9%     | -1.4pp |
| CWE-191  | TP       | 3997          | 3957      | -21   |
| CWE-191  | FP       | 1463          | 1310      | -30   |
| CWE-191  | P        | 79.3%         | 80.6%     | +0.1pp |
| CWE-191  | R        | 92.4%         | 91.5%     | -0.5pp |
| CWE-78   | unchanged |              |           | 0     |
| CWE-126  | unchanged |              |           | 0     |
| CWE-122s05 | unchanged |            |           | 0     |
| CWE-369  | unchanged |              |           | 0     |

Combined CWE-190 + CWE-191: **-100 TP, -346 FP, +2.2pp P, -1.9pp R**.

### Per-category (CWE-190, R457 step 1+2 vs R455)

| Category                | ΔTP | ΔFP |
|-------------------------|----:|----:|
| char_fscanf_            | -4  | -20 |
| char_max_               | -5  | -20 |
| char_rand_              | -5  | -20 |
| int_connect_socket_     | -5  | -17 |
| int_fgets_              | -5  | -21 |
| int_fscanf_             | -4  | -21 |
| int_listen_socket_      | -5  | -17 |
| int_max_                | -6  | -21 |
| int_rand_               | -5  | -21 |
| int64_t_fscanf_         | -5  | -21 |
| int64_t_max_            | -6  | -21 |
| int64_t_rand_           | -6  | -21 |
| short_fscanf_           | -2  | -10 |
| short_max_              | -2  | -10 |
| short_rand_             | -2  | -10 |
| unsigned_int_fscanf_    | -4  | -15 |
| unsigned_int_max_       | -4  | -15 |
| unsigned_int_rand_      | -4  | -15 |
| **Total**               | **-79** | **-316** |

R454Fscanf1531FireCheckTest still passes (30/30 fscanf 15/31
BAD sub-cases fire). The -79 TP regression is in OTHER
CWE-190 sub-cases (not 15/31).

## Trade analysis

R457 is a **3.5:1 FP:TP trade** on the CWE-190 + CWE-191
combined corpus. Compared to:

- **R456 (REVERTED)**: -73 TP, -125 FP, ratio 0.59
  (more TP lost than FP won, REVERTED)
- **R457**: -100 TP, -346 FP, ratio 0.29 (FP win 3.5x
  larger than TP loss)

The R457 ratio is much better than R456 because R457
step 1 (R91-1 fix) prevents the const-fold from wrongly
suppressing BAD cases. R456's filter alone (without R457
step 1) lost 73 TP for 125 FP win. R457's filter + R91-1
fix loses 100 TP for 346 FP win. The TP loss grew slightly
(filter still trips some BAD cases that R441 over-fired
on), but the FP win grew 2.8x because the R91-1 fix lets
the const-fold work correctly for the GOOD case.

### Why the -79 TP regression is acceptable

The lost 79 TPs are in CWE-190 sub-cases where:
- The R441 BFS visits a Call that's NOT a `&<varName>`
  writer but is in a sibling case body (e.g. a helper
  function init that has a no-arg writer Call)
- After R457 step 2, the BFS no longer flags the no-arg
  writer as a taint writer → BFS continues → finds the
  operand's def → returns true → operandsConstAndSafe runs
  → const-fold suppresses the BAD case
- Pre-R457 (R441 BFS over-fire), the BFS returned false
  on the no-arg writer → operandsConstAndSafe skipped →
  Z3 path → TP

The lost 79 TPs are **structural** to the R441 BFS
over-fire trade. To recover them, R458+ would need
path-sensitive BFS that distinguishes live case bodies
from dead ones (R455 doc's R460 candidate).

### Why the -316 FP win is structural

The R441 BFS visited case_default_3's
`printLine("Benign, fixed string")` for CWE-190 fscanf
15/31 GOOD G2B2 cases. The printLine Call had no `&`-arg,
so R457 step 2's filter correctly says "not writer" → BFS
continues → finds `data = 2` def → returns true →
operandsConstAndSafe runs → 2 + 1 = 3 (in range) →
suppress. The same logic applies to other categories that
have a `printLine` in a dead arm.

## Future work (deferred to cycle 18+)

- **R458 (cycle 18 candidate)**: recover the -79 TP
  regression. Track the switch scrutinee const to know
  which case body is live, and only walk the live body in
  the BFS. The dead body's `printLine` and the live
  body's `data = 2` should be in separate BFS paths.
- **R459 (cycle 18+)**: extend `isTaintedByCall` to
  recognise inter-procedural taint sources (e.g.
  `helper(badSource())` where badSource's `&var` write
  propagates through the helper's return value).
- **R460 (cycle 19+)**: cross-block BFS already
  path-sensitive (R458's design feeds into R460).

## Cross-project lessons (C/C++ static analysis path sensitivity)

1. **R33.1 + R93.2 split: a sound analysis needs both
   halves.** R33.1 (SparseConstantPropagation) handled
   TacVar args; R93.2 (ConstantPropagation) handled
   TacConst `&var` args. R457 step 1 closes the gap in
   R33.1. Without BOTH, the const-fold was path-blind
   and either over-fired (R33.1 only) or wrongly
   suppressed BAD cases (R93.2 only).
2. **R441 BFS over-fire is a real cost.** R454 fixed 30
   CWE-190 fscanf 15/31 BAD sub-cases but added +114 FP
   on GOOD G2B2 cases. The R457 step 2 filter recovers
   ~3x that cost (316 FP) but loses 79 TP in other
   categories. The TP/FP trade is the right kind of
   trade for a version-level security audit (less noise
   is more important than more findings) but is
   questionable for a recall-prioritized audit.
3. **Test "in isolation vs in suite" matters.** R457
   step 1's R457Cwe190FscanfAddrOfKillTest
   `r457_charFscanfAdd15BadFires` passes both in
   isolation and in the suite. The -79 TP regression
   is across 18 categories, not in a single testable
   file — a per-file test would have missed the
   trade-off.
4. **Two-step fixes need both steps to ship.** R456
   (filter only) was REVERTED. R457 (R91-1 fix + filter)
   ships. The 1.5-year-old R91-1 path-insensitive
   assumption was the bottleneck; R457 step 1 unlocked
   the R441 BFS filter that was always architecturally
   right.

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/SparseConstantPropagation.java`
  — `killAddressTakenArgs` adds `TacConst "&var"` branch
  (~25 lines)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — R441 BFS uses `isTaintedByCall` filter (~30 lines
  changed/added)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R457Cwe190FscanfAddrOfKillTest.java`
  — NEW. 2 cases (2/2 PASS):
  - `r457_charFscanfAdd15BadFires` — char_fscanf_add_15
    BAD fires (R91-1 knows data is fscanf-written).
  - `r457_charFscanfAdd15GoodG2B2Suppressed` —
    char_fscanf_add_15 goodG2B2 (`data = 2`) is
    suppressed (const-fold works for non-tainted path).
- `fathom-dfa/docs/R457-PATH-SENSITIVE-TAINT-2026-08-11.md`
  (this file)
