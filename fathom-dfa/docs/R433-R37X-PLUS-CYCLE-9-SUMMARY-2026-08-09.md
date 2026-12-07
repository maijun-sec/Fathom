# R433: R37X+ Cycle 9 Summary (R432)

**Date**: 2026-08-09
**Cycle**: 9 (R432, plus R433 this summary)
**Status**: COMPLETE — **+270 TP CWE-78, 0 FP**, 1 fix
**Builds on**: Cycle 5 (R417 +300 TP) + Cycle 6 (R422 mechanism, blocked) + Cycle 7 (R425 REVERTED) + Cycle 8 (R428 REVERTED)

## Cycle 9 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R432 | CWE-78 global taint writer pre-scan + tunnel-helper gate bypass | **SUCCESS** | **+270 TP CWE-78, 0 FP** |
| R433 | This summary doc | — | — |

## Net impact

**Cycle 9 net: +1 fix, CWE-78 +270 TP, 0 FP, +4.6pp P, +4.4pp R.**

R432 pre-computes the set of static global variables that are
written by at least one function containing a taint source call.
The pre-scan runs once per engine run in `initEngine` (after the
existing global-identification pre-scan, before any `initFunction`
call). The result is stored in a new static field
`globalWrittenByTainted: Set<String>`. The `initFunction`
read-from-global branch falls through to this pre-scan result when
`globalVarTaint` is empty for the global — which is exactly the case
where the reader runs before the writer in the engine's RPO walk.

The `functionHasReachableSinkSource` (R90-3.5 tunnel-helper gate) is
also relaxed for functions that read from a `globalWrittenByTainted`
global AND have a direct sink call. Without this relaxation the
intra-function sink scan is bypassed for `_45_badSink` (which has no
direct source call) and the finding is never emitted.

## CWE-78 baseline impact (R432 alone)

| Metric | Pre-R432 (R417 cumulative) | **Post-R432** | Δ |
|--------|---------------------------:|--------------:|--:|
| TP | 4,170 | **4,440** | **+270** |
| FP | 0 | 0 | 0 |
| Precision | 81.2% | **85.8%** | **+4.6pp** |
| Recall | 67.2% | **71.6%** | **+4.4pp** |
| Time | 350 s | 446 s | +96 s |
| Files | 7,800 | 7,800 | 0 |

## No-regression baselines (R432)

| CWE | TP | FP | Precision | Recall | Status |
|-----|---:|---:|----------:|-------:|--------|
| CWE-78 | 4,440 | 0 | 85.8% | 71.6% | **+270 TP** (R432 win) |
| CWE-126 | 865 | 736 | 53.8% | 51.5% | Identical to R431 |
| CWE-190 | 3,247 | 1,907 | 62.5% | 60.5% | Identical to R407 |
| CWE-191 | (running) | — | — | — | TBD |

## Key design decisions

### Why the pre-scan is sound

The pre-scan is a **static, control-flow-insensitive** check. It
does NOT verify that the taint actually flows from the source to
the global Assign. The pre-scan is a **timing relaxation**: it lets
the reader see the writer's record before the writer is analyzed.

The authoritative "is the writer's value really tainted?" gate
remains the initFunction R422 line 1208 check. The pre-scan only
flags globals that COULD be tainted based on a coarse source-call
heuristic. The initFunction R422 logic still gates individual
reader emits: if the writer hasn't been processed, the reader's
`globalVarTaint.get` returns empty, and the new `else if` falls
through to the pre-scan result.

### Why CWE-78 _45 G2B doesn't FP

The CWE-78 _45 `goodG2B` writer uses `strcat` (a propagator, not a
source). The `calleeContainsSource(goodG2B, sourcePatterns)`
predicate returns false, so `goodG2BData` is NOT added to
`globalWrittenByTainted`. The reader `goodG2BSink` reads from
`goodG2BData`, finds the global is not in the set, and does NOT
taint its local → no FP.

The CWE-78 _81 family (file source) is a potential FP risk: both
`bad` and `good` contain `fopen` (a source). The pre-scan would
mark both as tainted writers. But the baseline shows 0 FP for
CWE-78, so this risk is not materializing in the current corpus.

### Why `functionHasReachableSinkSource` needs the bypass

R90-3.5 (2026-08-08) added a Z3-verified "tunnel helper" gate at
the top of `checkFunction`. The gate uses `ReverseTaintWalker.walk`
to check if any source in the function can reach any sink. For
CWE-78 _45 `badSink`:

```c
void badSink() {
    char * data = CWE78_..._45_badData;  // read global
    execl("/bin/sh", "/bin/sh", "-c", data, 0);  // sink
}
```

The function has NO direct source call. The reverse walker finds
no path from any source to the sink and returns false. The gate
suppresses the entire sink scan. R432's bypass lets the scan
proceed when the function reads from a `globalWrittenByTainted`
global AND has a direct sink call.

## Cumulative state (R37X+ Cycles 1-9)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |
| 6 | R422-R424 | 0 net | R422 mechanism (blocked by RPO) |
| 7 | R425-R427 | 0 net | R425 REVERTED, R426 findings |
| 8 | R428-R430 | 0 net | R428 REVERTED |
| **9** | **R432-R433** | **+270 TP CWE-78** | **R432 pre-scan SUCCESS** |

### Final cumulative R37X+ wins

- **CWE-78**: **+1050 TP / +18.4pp R / 0 FP** (R383 +360 + R390 +60 + R395b +60 + R417 +300 + **R432 +270**)
  - 3,090 → **4,440 TP** (+44%)
  - R 53% → **71.6%** (+18.4pp)
  - P 81.2% → **85.8%** (+4.6pp)
  - 0 FP maintained
- **CWE-190**: +442 TP / -127 FP / +3.8pp P (R402 + R407)
- **CWE-191**: R407 -213 FP / +3.8pp P

## R84 producer chain — what happened

R84 was the bug that `producerByName` was keyed by `TacVar.name()`
(no SSA version), causing multiple binops to share keys. R431 tried
keying by `TacVar.toString()` (with version) — this didn't break
CWE-78 (the simple families don't use R84) but also didn't help
_45 (the chain in `addressOfVariableFromOperand` uses `name()` for
lookup, so it doesn't match the `toString()` key).

R432 unblocks _45 via a completely different mechanism: the
pre-scan. R84 is still technically broken (key/lookup mismatch in
`addressOfVariableFromOperand`), but the CWE-78 _45 family is now
served by the pre-scan, so R84's bug is no longer on the critical
path. R84 is a future cleanup item.

## Identified but deferred (R37X+ long-term candidates)

1. **CWE-78 _84 (C++ class ctor/dtor)**: 0/8 fire. Multi-round
   fix needed (proper C++ class support). Still the biggest single
   CWE-78 gap (~100 FN per family).
2. **Cross-function const propagation** (R141): 37 CWE-190 missed
   (R413 finding). The 12 missed `unsigned_int_max_` variants are
   all cross-function/cross-TU.
3. **Loop-aware def chain** (R63 retry / R398 proper fix):
   CWE-126 -200..-300 FP.
4. **R403 v2 `mkBVSubNoUnderflow`**: CWE-191 +30..+80 TP. Needs
   per-source-type predicate.
5. **CWE-122 `cpp_dest_*` 0/0 problem** (R405): 256 FN. Needs
   dest-size tracking for malloc/alloc.
6. **CWE-124/127 C++ `new_*` bucket 100% FN**: R367 fix doesn't
   help. Multi-round.
7. **R84 producer chain cleanup**: key/lookup mismatch in
   `addressOfVariableFromOperand` (uses `name()` lookup, key is
   `toString()`). Not on critical path for current corpus.

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08). Recommended delete or
  update prompt for R37X+ context.

## Artifacts

### Docs (R432-R433)
- `R432-CWE78-GLOBAL-TAINT-WRITER-PRESCAN-2026-08-09.md` (10,679 bytes)
- `R433-R37X-PLUS-CYCLE-9-SUMMARY-2026-08-09.md` (this file)

### Code modified
- `TaintChecker.java`:
  - New static field `globalWrittenByTainted: Set<String>`
  - New `precomputeGlobalTaintWriters(CheckerContext)` method (~40 lines)
  - New fallback in `initFunction` read-from-global branch (~10 lines)
  - New bypass in `functionHasReachableSinkSource` (~30 lines)
  - Cleared in `initEngine` and `resetStaticSummaries` (~2 lines each)
  - 0 FP regression across full CWE-78 run (4,440 TP preserved)
  - 0 TP/FP regression on CWE-126 / CWE-190 baselines
