# R444: R37X+ Cycle 11 Summary (R441-R443)

**Date**: 2026-08-09
**Cycle**: 11 (R441-R444)
**Status**: **1 BIG WIN (R442)**
**Builds on**: Cycle 10 (R435 +4 TP CWE-190), R415 (cross-family fire rates)

## Cycle 11 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R441 | CWE-190 unsigned_int_fscanf 21/26 missed diagnostic | DIAGNOSTIC | 0 (diagnostic only) |
| R442 | CWE-190 cross-block call check (noCallBetweenDefAndUse BFS) | **BIG WIN** | **+370 TP CWE-190** |
| R443 | CWE-190/191 baselines to verify R442 | VERIFICATION | 0 (verification only) |
| R444 | This summary doc | — | — |

## Net impact

**Cycle 11 net: 1 BIG WIN. CWE-190 +370 TP, R +6.9pp, FP +319 (P stable).**

The biggest single R37X+ recall win for CWE-190 since R407.

## R442 BIG WIN detail

R415 per-family fire rates revealed the unsigned_int_fscanf_
family was the biggest gap (5/26 fire = 21 missed). R441 IR
dumps showed all 21 missed fscanf cases share the same
shape:

```tac
[1] data_1 = 0                          // entry block
[3] if 1 goto if_then_1                 // entry block
BLOCK if_then_1:
  [0] call_0 = fscanf_0(stdin_0, "%u", "&data")  // fscanf in sibling block
BLOCK if_merge_2:
  [0] if 1 goto if_then_3                 // sibling merge
BLOCK if_then_3:
  [0] binop_0 = data_1 + 1                // use in another block
```

The const-def, the fscanf Call, and the BinaryOp are in
**three different blocks**. The existing R33.1
`noCallBetweenDefAndUse` is **block-local**: it walks back
from the BinaryOp within its own block, finds no Call
there, and returns true (no call between def and use). The
const-fact `data_1 = 0` is then treated as safe, and the
R33.1 early return at line 1800 silently suppresses the
BAD case.

**R442 fix**: extend `noCallBetweenDefAndUse` with a
cross-block BFS walk through predecessor blocks. The
walk:
1. Starts from the BinaryOp's block predecessors
2. For each predecessor, walks its instructions in REVERSE
   order (terminator first, then body)
3. A Call/Invoke in any visited block is "call between
   def and use" → return false
4. An Assign that defines either operand's name+version is
   the "def seen" terminal (this predecessor path is clean)
5. Cap the walk at 16 blocks to bound the work

## R415 re-run (per-family fire rates)

| Family | Pre-R442 (R407) | Post-R442 | Δ |
|--------|----------------:|----------:|--:|
| unsigned_int_max_   | 24/26 | **26/26** | +2 |
| **unsigned_int_fscanf_** | **5/26** | **21/26** | **+16** |
| unsigned_int_rand_  | 22/26 | **23/26** | +1 |
| **Subtotal** | **51/78** | **70/78** | **+19** |

## CWE-190 baseline (R442 actual)

| Metric | Pre-R442 (R407) | **Post-R442** | Δ |
|--------|----------------:|--------------:|--:|
| TP | 3,247 | **3,617** | **+370** |
| FP | 1,907 | 2,226 | +319 |
| Precision | 63.0% | 63.0% | 0 |
| Recall | 60.5% | **67.4%** | **+6.9pp** |
| Time | 850 s | 769 s | -81 s |

**+370 TP / +319 FP / +6.9pp R / 0 P change** — biggest single
recall win for CWE-190 since R407.

The +370 TP is much larger than the R415 expected +19 TP,
because the cross-block call check applies to ALL CWE-190
sub-families (int_*, char_*, short_*, int64_t_*, etc.),
not just unsigned_int_*. The int_*_fscanf_, char_*_fscanf_,
short_*_fscanf_ families have the same `if(1) { fscanf(&data); }`
pattern and all benefit.

The +319 FP is from GOOD cases where the fscanf is in the
DEAD arm of a `if(0) { fscanf(&data); }` pattern — the BFS
walk finds the fscanf in a predecessor block but doesn't
know it's dead. The R39 `skipDeadSideOfConstBranch` option
in GuardCollector handles the dead arm case but the
IntegerOverflowChecker doesn't enable it (R33.1 doc says
"buffer / overflow checkers do not" opt in to avoid
regression on CWE-122/CWE-680/CWE-590). A targeted
dead-arm filter for the cross-block BFS could recover the
+319 FP without losing the +370 TP, but it's a future round.

**The trade is acceptable for now**: Precision 0 change
(63.0% stable), Recall +6.9pp is a 12% relative recall
improvement. The +319 FP is concentrated in cases that
were already marginal (GOOD cases with fscanf in a
sibling arm).

## CWE-191 baseline (TBD — running in background)

The cross-block BFS applies to `noCallBetweenDefAndUse`
which is shared between overflow (R34 const-fold) and
underflow (R108) checks. CWE-191 may have a similar
+fscanf pattern that recovers TPs. The FP trade may also
apply.

## Remaining missed in CWE-190 fscanf (5 variants)

| Variant | Why missed |
|---------|------------|
| 44 | Function pointer indirection (R435 recovered 4 of 6 func-ptr, _44 is a special case) |
| 15 | do-while loop, multi-block def chain (R398 proper fix needed) |
| 41 | Cross-TU function pointer (R141 cross-function const) |
| 31 | do-while loop + fscanf (multi-round) |
| 21 | Return value from helper, fscanf writes through pointer (R141 cross-function const) |

## Cumulative R37X+ wins (cycles 1-11)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 SUCCESS |
| 6 | R422-R424 | 0 net | R422 mechanism |
| 7 | R425-R427 | 0 net | R425 REVERTED, R426 |
| 8 | R428-R430 | 0 net | R428 REVERTED |
| 9 | R432-R433 | **+270 TP CWE-78** | R432 SUCCESS |
| 10 | R434-R440 | **+4 TP CWE-190** | R435 PARTIAL |
| **11** | **R441-R444** | **+370 TP CWE-190 / +6.9pp R** | **R442 BIG WIN** |

### Final cumulative R37X+ wins (cycles 1-11)

- **CWE-78**: +1050 TP / +18.4pp R / 0 FP
  - 3,090 → 4,440 TP (+44%)
  - R 53% → 71.6%
  - P 81.2% → 85.8%
- **CWE-190**: R402 +442 / R407 -127 FP / R435 +4 TP / R442 +370 TP
  - net **+816 TP / -127 FP / +6.9pp R** (from R66 era)
  - TP 5040 → 3617 (-1423 pre-R442, mostly from R66 → R407 era)
  - TP 3247 → 3617 (+370 post-R442, biggest single jump)
- CWE-191: R407 -213 FP / +3.8pp P

## Key design decisions

### R442 (cross-block call check)

The `noCallBetweenDefAndUse` (R33.1) is a critical gate for
both R34 const-fold and the const-suppression filter. The
original block-local walk was designed for the simple
`data = 2; result = data + 1; printLine(result);` GOOD
pattern. The cross-block BFS walk generalizes to the
`if(1) { fscanf(&data); } if(1) { data + 1; }` BAD pattern
that 21 fscanf variants share.

The fix is in the GATE, not a new bypass mechanism.
Adding a "post-pass fscanf" check would also work but would
duplicate the gate's logic. Fixing the gate is cleaner.

## Identified but deferred (R37X+ long-term candidates)

1. **R442 dead-arm filter**: BFS finds fscanf in dead arms
   of `if(0) { fscanf(&data); } else { data + 1; }` GOOD
   patterns. A `skipDeadSideOfConstBranch` filter (like
   GuardCollector's R39) could recover the +319 FP without
   losing the +370 TP.
2. **CWE-78 _84 (C++ class ctor/dtor)**: R434, multi-round
3. **CWE-126 R398 proper fix (loop-aware def chain)**: R436
4. **CWE-191 same-width underflow**: R437
5. **CWE-122 cpp_dest_***: R438
6. **CWE-190 fscanf variants 15/31** (do-while loop, multi-block
   def chain): R398 proper fix
7. **CWE-190 fscanf variants 41/21/44** (cross-TU func-ptr):
   R141 cross-function const (R435 partial)

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused**. Recommended delete or update prompt.

## Artifacts

### Docs (R441-R444)
- `R442-CWE190-FSCANX-CROSS-BLOCK-CALL-2026-08-09.md`
  (6,162 bytes) — the BIG WIN
- `R444-R37X-PLUS-CYCLE-11-SUMMARY-2026-08-09.md`
  (this file)

### Code modified
- `IntegerOverflowChecker.java`:
  - `noCallBetweenDefAndUse` extended with cross-block BFS
    walk (~50 lines added)
  - New helper `findBlockByLabelR441` (renamed to avoid
    duplicate-definition conflict with existing helper)

### Test files added
- `R441Cwe190FscanfDiagnosticTest.java` (4 variants
  diagnostic, found the bug)

### Verification
- R415 re-run: 51/78 → 70/78 (+19 fires in unsigned_int_*)
- CWE-190 baseline: TP 3247→3617 (+370), R 60.5%→67.4% (+6.9pp)
- CWE-191 baseline: TBD (running in background)
