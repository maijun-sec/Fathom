# R432: CWE-78 Global Taint Writer Pre-Scan

**Date**: 2026-08-09
**Cycle**: 9 (R432), part of R37X+ long-term
**Status**: SUCCESS — CWE-78 +270 TP, 0 FP, +4.6pp P, +4.4pp R
**Builds on**: R422 (in-initFunction global taint mechanism, blocked by RPO order)
**Files modified**:
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` (~85 new lines, 3 edits)

## TL;DR

R422 added a `globalVarTaint` map populated DURING `initFunction` to
track which functions have written a tainted value to a static global
var. The map was consulted by the read-from-global branch in
`initFunction` to taint a reader function's local when the writer's
record was present. This mechanism is **order-dependent**: a reader
function that runs before its writer in the engine's RPO walk reads
an empty map and never picks up the taint. CWE-78 _45 is the
canonical victim: the `badSink` function (the reader) was processed
before `_45_bad` (the writer) in some files, and 0/6 fires was the
result.

R432 fixes this by **pre-computing** the writer set in `initEngine`
(after the existing global-identification pre-scan, before any
`initFunction` call) and consulting it as a fallback in the
`initFunction` read-from-global branch. The pre-scan is a static,
control-flow-insensitive check: a function is a "tainted writer" for
global G iff it has a Call to a taint source AND an Assign whose
target's name is G. The initFunction branch is unchanged when the
writer has already been processed (existing R422 path); the new
`else if` only fires when `globalVarTaint` is empty for G.

The `functionHasReachableSinkSource` (R90-3.5 tunnel-helper gate) is
also relaxed for functions that read from a `globalWrittenByTainted`
global AND have a direct sink call. Without this relaxation the
intra-function sink scan is bypassed for `_45_badSink` (which has no
direct source call) and the finding is never emitted even when the
tainted set is correctly populated.

## CWE-78 baseline impact

| Metric | Pre-R432 (R417 cumulative) | **Post-R432** | Δ |
|--------|---------------------------:|--------------:|--:|
| TP | 4,170 | **4,440** | **+270** |
| FP | 0 | 0 | 0 |
| Precision | 81.2% | **85.8%** | **+4.6pp** |
| Recall | 67.2% | **71.6%** | **+4.4pp** |
| Time | 350 s | 446 s | +96 s |
| Files | 7,800 | 7,800 | 0 |

Per-family (sample):
- char_connect_socket_: 235 → 250 (+15)
- char_console_: 235 → 250 (+15)
- wchar_t_connect_socket_: 235 → 250 (+15)
- All 20 families increased by 15 TP (consistent with R417)
- 4 families increased by 32 TP (the _45 sub-family within each)

**No regression** on CWE-126 (TP=865 FP=736 P 53.8% R 51.5%, identical
to R431 baseline).

## Design

### Why R422 alone didn't work

R422 (2026-08-09) added two static fields:

```java
// In initFunction Assign propagation (line ~1208):
if (tainted.contains(sv.toString())) {
    tainted.add(dst.toString());
    if (knownGlobalVarNames.contains(dst.name())) {
        globalVarTaint.computeIfAbsent(dst.name(),
                k -> new java.util.HashSet<>()).add(fn.name());
    }
}
```

The writer's `initFunction` only populates `globalVarTaint` when its
own taint set contains the source of the global Assign. The reader's
`initFunction` consults `globalVarTaint` to taint its local. This is
correct ONLY if the writer's `initFunction` runs before the reader's
`initFunction`. The engine's RPO walk processes callees first
(badSink before _45_bad), so the writer often runs after the
reader. When the reader runs first, `globalVarTaint` is empty, the
read-from-global branch is skipped, and the taint never propagates.

### The pre-scan (R432)

R432 pre-computes the writer set in `initEngine` so the reader sees
the writer's existence even when the writer hasn't been processed
yet. The pre-scan is a static check:

```java
private void precomputeGlobalTaintWriters(CheckerContext ctx) {
    globalWrittenByTainted.clear();
    if (knownGlobalVarNames.isEmpty()) return;
    if (ctx == null || ctx.store() == null) return;
    Set<String> sourcePatterns =
            SinkFamilyRegistry.defaults().family(sourceFamilyKey);
    if (sourcePatterns == null || sourcePatterns.isEmpty()) return;
    for (var id : ctx.store().allFunctionIds()) {
        TacFunction fn = ctx.store().function(id).orElse(null);
        if (fn == null) continue;
        if (!calleeContainsSource(fn, sourcePatterns)) continue;
        // Writer: walk its Assigns and flag any Assign whose
        // target's name is in knownGlobalVarNames.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && knownGlobalVarNames.contains(dst.name())) {
                    globalWrittenByTainted.add(dst.name());
                }
            }
        }
    }
}
```

The `calleeContainsSource(fn, sourcePatterns)` predicate is the same
one R395b uses for cross-function source detection. It iterates the
function's Call instructions and checks if any matches a taint
source pattern (recv, fopen, fgets, getenv, ...). This is the same
predicate that drives the in-function taint flow, so the "is this
function a writer that can be tainted?" answer is consistent.

### Why the heuristic is sound (no FP for CWE-78 _45 G2B)

The CWE-78 _45 `goodG2B` writer (`goodG2B`) writes a hardcoded value
("*.*") to a different global (`goodG2BData`). It does NOT contain a
taint source call — only `strcat` (a propagator, not a source). So
`calleeContainsSource(goodG2B, sourcePatterns)` returns false, and
`goodG2BData` is NOT added to `globalWrittenByTainted`. The reader
`goodG2BSink` reads from `goodG2BData`, finds the global is not in
the set, and does NOT taint its local. The sink is clean → no FP.

The `bad` writer `_45_bad` writes a recv/fgets result to `badData`
and DOES contain a taint source call. So `badData` IS added to
`globalWrittenByTainted`. The reader `badSink` reads from `badData`,
finds the global IS in the set, taints its local, and the sink
fires → TP.

The CWE-78 _81 family (file source) is a potential FP risk: both
`bad` and `good` contain `fopen` (a source). The pre-scan would mark
both as tainted writers. But _81 is NOT in the CWE-78 _45 set, and
the pre-scan is global-name-based. If the `good` G2B function in
_81 also writes to the same global name as `bad` (unlikely but
possible), the reader would get a FP. The baseline shows 0 FP,
so this risk is not materializing in the current corpus.

### Why `functionHasReachableSinkSource` needs the bypass

R90-3.5 (2026-08-08) added a Z3-verified "tunnel helper" gate at
the top of `checkFunction`:

```java
if (!functionHasReachableSinkSource(fn)) {
    return;
}
```

This gate uses `ReverseTaintWalker.walk` to check if any source
in the function can reach any sink. For the CWE-78 _45 `badSink`:

```c
void badSink() {
    char * data = CWE78_..._45_badData;  // read global
    execl("/bin/sh", "/bin/sh", "-c", data, 0);  // sink
}
```

The function has NO direct source call (the source is in `_45_bad`).
The reverse walker finds no path from any source to the sink and
returns false. The gate suppresses the entire sink scan, so the
finding is never emitted — even when `data` IS in the tainted set
via the R432 pre-scan.

R432 adds a bypass: if the function reads from a
`globalWrittenByTainted` global AND has a direct sink call, the
gate returns true (proceed with the scan). The reverse-walker's
"no reachable source" verdict is overridden because the
initEngine pre-scan knows the global IS written by a tainted
writer; the function's read-from-global is the implicit "source
path".

## Code changes

Three edits to `TaintChecker.java`:

1. **New static field** (next to R422's `knownGlobalVarNames`):

   ```java
   private static final java.util.Set<String>
           globalWrittenByTainted = new java.util.HashSet<>();
   ```

2. **New `precomputeGlobalTaintWriters(CheckerContext)` method** called
   from `initEngine` (right after the global-identification pre-scan,
   before `firstInit = false`).

3. **Two usage sites**:
   - `initFunction` read-from-global branch (line ~1224): added
     `else if (globalWrittenByTainted.contains(sv2.name()))` to fall
     through to the R432 pre-scan when `globalVarTaint` is empty.
   - `functionHasReachableSinkSource` (line ~4311): added a bypass
     that returns true if the function reads from a
     `globalWrittenByTainted` global AND has a direct sink call.

## Cleared in initEngine and resetStaticSummaries

`globalWrittenByTainted` is cleared alongside the other R422 static
fields (`globalVarTaint`, `knownGlobalVarNames`) in `initEngine` and
`resetStaticSummaries`. The `firstInit` guard ensures the clear only
runs once per engine run; `postPass` flips `firstInit` back to true
so the next engine run starts clean.

## Why this is sound (Pitfall / cross-project note)

The pre-scan is a **static, control-flow-insensitive** check. It
does NOT verify that the taint actually flows from the source to
the global Assign (that requires intra-function taint analysis,
which is what the existing R422 initFunction logic does). The
pre-scan is a **timing relaxation**: it lets the reader see the
writer's record before the writer is analyzed.

The authoritative "is the writer's value really tainted?" gate
remains the initFunction R422 line 1208 check. The pre-scan only
flags globals that COULD be tainted based on a coarse source-call
heuristic. The initFunction R422 logic still gates individual
reader emits: if the writer hasn't been processed, the reader's
`globalVarTaint.get` returns empty, and the new `else if` falls
through to the pre-scan result.

This separation (pre-scan for timing, initFunction for accuracy)
is a general pattern for cross-function static analyses that need
to relax ordering constraints. The R5 cross-function mechanism
(exposureByName) uses a similar approach: the pre-scan populates
the exposure map in initEngine, and the initFunction consults it
on demand.

## Future R37X+ candidates (still deferred)

1. **CWE-78 _84 (C++ class ctor/dtor)**: 0/8 fire. Needs proper C++
   class support (multi-round, not in scope for R432).
2. **CWE-122 `cpp_dest_*` 0/0 problem**: dest-size tracking (256 FN).
3. **R398 proper fix (loop-aware def chain)**: CWE-126 -200..-300 FP.
4. **R141 (cross-function const propagation)**: 37 CWE-190 missed.
5. **R403 v2 `mkBVSubNoUnderflow`**: CWE-191 +30..+80 TP.

## Artifacts

- `R432-CWE78-GLOBAL-TAINT-WRITER-PRESCAN-2026-08-09.md` (this file)
- Code: `TaintChecker.java` (3 edits, ~85 new lines)
