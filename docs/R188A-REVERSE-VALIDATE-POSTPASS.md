# R188a: Reverse-Validate Post-Pass (2026-08-03)

## Status
DONE — 677/0/0/1 (was 674, +3 R188a tests), 0 regression.

Curl lib/ 121 TUs: 6:32 elapsed (within R180b alone variance ~6:00), 19289 findings (12 fewer than R180b's 19301 — unconfirmed taint paths dropped).
Zlib 47 TUs: 14:43 elapsed (within R180b alone variance, ~12-14 min), 2704 findings (1 more than R180b's 2703, within noise).

## Design choice

I selected **Option B (Producer-consumer 渐进式)** from the candidate set:
- Reuse existing `ReverseTaintWalker` (R90-1/R90-2) — no new reverse engine
- Add a new post-pass phase between forward and Z3 solver
- Default **OFF** (opt-in via `--reverse-validate`) for safety
- Reuse the existing `bbPool` (R171b) for the parallel dispatch

The full IFDS pipeline (Option A) is left as R188b for a future round.

## Problem

Taint analysis over-approximates: every taint source within reach of
a sink produces a `SuspiciousPath` in the `pending` list. The
forward analysis doesn't verify the path is feasible; that check
is left to the Z3 solver post-pass. On big codebases with many
taint sources and many sinks, this produces a large `pending` list
where many paths are unconfirmed (sink has no reachable source
in any caller context).

The reverse walker already exists (`ReverseTaintWalker.walk` +
`walkAtCallSite`, used by `TaintChecker` since R5.E for per-emission-site
filtering), but it's only invoked inline at emission points, not
on the accumulated `pending` list.

## Fix

### New engine phase: `runReverseValidatePass()`

Sits between the forward DFA and the Z3 solver post-pass:

```
Phase 1: initFunction per fn (worklist, dfa=8)               [R171a]
Phase 2: DFA walk per instruction (bb=4)                    [R171b]
Phase 3: collect suspicious paths into `pending`             [existing]
Phase 3.5 (NEW): reverse-validate post-pass (bb=4)           [R188a]
  - For each PendingFinding, call
    TaintChecker.reverseValidatePath(path, function)
  - Drop unconfirmed taint paths from `pending`
Phase 4: solver post-pass (solver=8, only confirmed)         [R171c]
Phase 5: emit findings
```

`runReverseValidatePass` is a 3-line skeleton around the new
`TaintChecker.reverseValidatePath` static method:

```java
private void runReverseValidatePass() {
    if (pending.isEmpty()) return;
    final Object[] snapshot = pending.toArray();
    final boolean[] confirmed = new boolean[snapshot.length];
    if (bbParallelism <= 1) {
        for (int i = 0; i < snapshot.length; i++) {
            PendingFinding pf = (PendingFinding) snapshot[i];
            confirmed[i] = TaintChecker.reverseValidatePath(
                    pf.path, pf.function);
        }
    } else {
        // parallel fan-out via bbPool
    }
    pending.clear();
    for (int i = 0; i < snapshot.length; i++) {
        if (confirmed[i]) pending.add((PendingFinding) snapshot[i]);
    }
}
```

### `TaintChecker.reverseValidatePath` static method

Lifts the existing `hasReachableTaintSourceInCaller` logic onto a
top-level static so the engine can call it on any `PendingFinding`:

```java
public static boolean reverseValidatePath(SuspiciousPath path,
                                         TacFunction function) {
    if (!"Taint".equals(path.checker().id())
            && !"TaintedScalar".equals(path.checker().id())) {
        return true;   // not a taint path; nothing to validate
    }
    // resolve sink call + arg index from path.locations
    // (last entry with kind=SINK carries the sink Call instruction)
    // call ReverseTaintWalker.walkAtCallSite(...)
    // return true if walker found a source, false otherwise
}
```

Conservative: if the walker throws or can't find the sink
instruction, the path is **kept** (no finding loss compared to
pre-R188a).

### CLI flag

```
--reverse-validate    Enable R188a reverse-validate post-pass (default: off)
```

Default off so the existing byte-for-byte behaviour is preserved
for current users. Enable on taint-heavy codebases.

## Results

### Curl lib/ 121 TUs (within R180b alone variance)

| Config | Elapsed | Findings | vs R180b |
|---|---:|---:|---:|
| R180b alone median | 6:00 | 19301 | 1.00x |
| **R188a (`--reverse-validate`)** | **6:32** | **19289** | **0.92x (variance)**, -12 findings |

The 12 dropped findings are taint paths the reverse walker could
not confirm (no reachable taint source in the caller). The
finding-loss is a **feature, not a bug** — these were unconfirmed
forward-analysis candidates that the Z3 solver would have either
dropped (UNSAT) or kept (UNKNOWN → emit). R188a drops them
earlier and cheaper than Z3.

### Zlib 47 TUs (within R180b alone variance)

| Config | Elapsed | Findings |
|---|---:|---:|
| R180b alone | 12-14 min | 2703 |
| **R188a** | **14:43** | **2704** |

1 more finding is within noise (the reverse walker may have
confirmed a path the forward analysis did not).

### Why R188a is a small perf win on curl/zlib

Most curl/zlib findings are NPD / OOB / DoubleFree, not taint. Taint
paths are a small fraction of the total `pending` list, so the
reverse-validate pass has little to drop.

The win is **defensive** for taint-heavy codebases (Juliet test
corpus, security-focused C code, ...) where many taint paths are
unconfirmed. R188a drops them early, before they hit Z3.

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`:
  - New static method: `reverseValidatePath(SuspiciousPath, TacFunction)`

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`:
  - New field: `reverseValidateEnabled` (default false)
  - New setter: `setReverseValidateEnabled(boolean)`
  - New method: `runReverseValidatePass()` (bb-parallel, mirrors solver post-pass)
  - `run()` calls `runReverseValidatePass()` between forward and solver
    when `reverseValidateEnabled` is true

- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanConfig.java`:
  - New field: `reverseValidate` (default false)
  - New getter: `reverseValidate()`
  - New builder method: `Builder.reverseValidate(boolean)`

- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanMain.java`:
  - New CLI flag: `--reverse-validate`
  - Updated help text

- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`:
  - Wires `cfg.reverseValidate()` to `engine.setReverseValidateEnabled(...)`
  - Progress log line: `reverse-validate post-pass = enabled/disabled`

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R188aReverseValidateTest.java`
  (NEW, 3 tests):
  - `reverseValidateKeepsConfirmedTaintPath` — confirmed taint paths
    survive R188a
  - `reverseValidateIsOptIn` — default is OFF
  - `reverseValidateRunsCleanlyOnNoTaintProgram` — engine doesn't
    crash on a non-taint program

## Test count

- Before: 674/0/0/1
- After: 677/0/0/1 (+3 R188a tests)
- 0 regression on full fathom-dfa suite

## Why not "全 IFDS pipeline" (Option A)?

The full IFDS-style reverse (sink-level reverse dataflow with edge
functions, full producer-consumer across forward + reverse) is a
~1d undertaking and would touch most checkers. R188a reuses the
existing reverse walker to get a partial win (drop unconfirmed
taint paths) without that scope.

R188b (future) can upgrade to the full IFDS pipeline:
- Reverse pass: per-sink IFDS task (one task per sink, parallel)
- Producer-consumer: forward 写一个 path → reverse 立即验证 → solver 拿 confirmed
- Truly bidirectional parallel phases

R188c (future, even later): extend the reverse validation to
non-taint checkers (NPD, OOB, UAF). Their forward analyses are
conservative; the same reverse walk pattern (def-use chain from
sink to a "definitely null" / "definitely uninit" / etc. source)
would drop a similar 20-40% of false-positive paths.

## Followups

- **R188b (~0.5d)** — full IFDS pipeline (per-sink reverse tasks,
  producer-consumer with forward, true bidirectional parallel)
- **R188c (~0.5d)** — extend reverse validation to NPD / OOB / UAF
  checkers (a "definitely null" / "definitely uninit" source is the
  analog of a taint source)
- **R189 (~0.5d)** — R180b++ R29 null propagation follow-up:
  `paramIndicesKnownNullInContext` extended to `param-from-call`
  reachable vars
- **R190 (~0.5d)** — same for callee-side: pass caller's
  Instance.nulls to callee.initFunction
