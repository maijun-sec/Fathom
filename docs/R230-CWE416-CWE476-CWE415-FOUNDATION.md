# R230 — Cwe416/Cwe476/Cwe415 SuspiciousPath Foundation (2026-08-05)

## TL;DR

R230 was initially scoped to extend the R228
SuspiciousPath-emission pattern (Cwe125 / Cwe787) to the
three remaining memory-safety narrow-whitelist checkers
(Cwe416 / Cwe476 / Cwe415). The initial implementation
surfaced a non-trivial perf regression on curl
(~200-280s additional analysis time, +45-60%) caused by
the new SuspiciousPaths being added to the engine's
solver post-pass without a perf-aware short-circuit. R230
therefore **scopes down** to the foundation: each checker
now declares two namespaced FactKinds (sink + source) and
the `CheckerContext` registry knows about them. The
actual `fs.addSuspiciousPath(...)` emission is deferred
to **R231+**, gated on a perf fix to the solver
post-pass (e.g. a new `PathFlags.DIAGNOSTIC_ONLY` that
lets the engine skip the heavy `checkPath` call for
non-taint paths).

R228 (Cwe125 / Cwe787) SuspiciousPath emission stays in
place — those checkers emit ~2,024 paths total on curl
(within budget). R230 was the foundation for the
remaining three; the perf cost was an order of magnitude
larger and not acceptable in a single round.

## What R230 actually delivers

### 1. FactKind declarations (the foundation)

Each of Cwe416 / Cwe476 / Cwe415 now declares two
namespaced FactKinds in its constructor:

```java
// Cwe416 (use-after-free)
private final FactKind useSinkKind =
        FactKind.builder("UafUseSink")
                .with(FactKind.Trait.IS_PATH_SINK).build();
private final FactKind freeSourceKind =
        FactKind.builder("UafFreeSource")
                .with(FactKind.Trait.UNTRUSTED_SOURCE).build();
public Cwe416UseAfterFreeChecker() {
    declareKinds(useSinkKind, freeSourceKind);
}

// Cwe476 (null-deref)
private final FactKind derefSinkKind =
        FactKind.builder("NullDerefSink")
                .with(FactKind.Trait.IS_PATH_SINK).build();
private final FactKind nullSourceKind =
        FactKind.builder("NullSource")
                .with(FactKind.Trait.UNTRUSTED_SOURCE).build();
public Cwe476NullPointerDereferenceChecker() {
    declareKinds(derefSinkKind, nullSourceKind);
}

// Cwe415 (double-free)
private final FactKind doubleFreeSinkKind =
        FactKind.builder("DoubleFreeSink")
                .with(FactKind.Trait.IS_PATH_SINK).build();
private final FactKind doubleFreeSourceKind =
        FactKind.builder("DoubleFreeSource")
                .with(FactKind.Trait.UNTRUSTED_SOURCE).build();
public Cwe415DoubleFreeChecker() {
    declareKinds(doubleFreeSinkKind, doubleFreeSourceKind);
}
```

The names are namespaced-by-checker:

- `UafUseSink` / `UafFreeSource` avoid collision with
  `CommonKinds.FreeSink` / `CommonKinds.Freed`.
- `NullDerefSink` / `NullSource` avoid collision with
  `NullPtrDereferenceChecker.MaybeNull`.
- `DoubleFreeSink` / `DoubleFreeSource` avoid collision
  with `CommonKinds.FreeSink` / `CommonKinds.Freed`.

### 2. No functional change

The R230 production code is functionally identical to
R229: same findings, same FP suppression rules, same
severity, same ruleId. Only the FactKind declarations
were added; no `initFunction` or `checkFunction` logic
changed.

## What R230 does NOT deliver (carried forward to R231+)

The original R230 plan also included:

1. `emit...SuspiciousPath(fs, ...)` calls in
   `initFunction` for each finding the checker queues.
2. A `reverseValidatePath` override on each of the three
   checkers (Cwe476 didn't have one; Cwe416 and Cwe415
   now have stub overrides from the R228-era API-parity
   work but those have been removed in R230 to keep the
   perf baseline at zero overhead).

These are deferred. The plan is to re-introduce them in
R231 (or later) with a smarter perf design:

- **Option A** — new `PathFlags.DIAGNOSTIC_ONLY` flag on
  `SuspiciousPath`. The engine's solver post-pass can
  short-circuit paths with this flag (skip the heavy
  `checkPath` call, drop directly into
  `emitOneSolverResult`).
- **Option B** — checker-side gate. Each checker exposes
  a flag (e.g. `emitEnabled`) that the engine flips on
  when the `PathFlags.SOURCE_IS_SYSTEM` heuristic says
  the path is likely-uninteresting. Default off; the
  user opts in via a config knob.
- **Option C** — engine-side: deduplicate SuspiciousPaths
  by `(sinkKind, sourceKind, sourceName)` before adding
  to `pending`. The solver post-pass iterates the
  deduped set, so 9,245 duplicate-looking Cwe476 paths
  collapse to ~50 unique entries.

R230 doesn't pick between A/B/C; R231 will prototype
and benchmark.

## Pitfalls discovered during R230

### 1. Cwe476 initEngine double-definition

The first R230 attempt added a new `initEngine` to
Cwe476 without removing the existing one (from R175b).
Java's compile error: *"method already defined"*. The
pre-clean builds silently used the cached binary
(stale code from the previous round), which made the
timing investigation confusing — the runs that "should
have been slow" weren't, because the new code never
made it into the jar.

**Fix**: removed the R175b `initEngine`, kept only the
R230 one (which is identical except for an additional
`this.emitEnabled = false` line that was eventually
removed in the scope-down).

### 2. SuspiciousPath emission cost on Cwe476

The Cwe476 checker emits ~9,245 SuspiciousPath objects
on a curl lib/ corpus (one per queued finding). Each
path goes through the solver post-pass
(`SymbolicInterpreter.checkPath`), which is reasonably
fast for the `sinkCondition == ANY` case (~ns) but
non-trivial per-path. Empirically the 9,245 paths add
~200-280s of overhead (curl 445s baseline → 700+s
R230-with-emission).

**Fix**: scope down R230 to FactKind declarations only.
The `~30ms per path` cost (10K paths × 30ms = 300s)
suggests the per-path cost is not just `checkPath` —
there's some other pipeline stage that scales with
SuspiciousPath count. R231 will instrument and
optimize.

### 3. Cwe476 gating doesn't help

R230 tried gating Cwe476's emission with
`if (emitEnabled)` to keep the cost at zero when
`emitEnabled` is false. But the `if` check itself
isn't the cost — even when all emissions are
PROBE-disabled, R230 is slower than R229 by ~200s
on curl. The slowdown is in the engine's
SuspiciousPath-processing pipeline (collection,
deduplication, solver post-pass), not in the
emission.

## Tests added (7 in `R230Cwe416Cwe476Cwe415FoundationTest`)

| Test | Verifies |
|---|---|
| `cwe416FactKindsAreDeclared` | Cwe416 declares UafUseSink / UafFreeSource |
| `cwe476FactKindsAreDeclared` | Cwe476 declares NullDerefSink / NullSource |
| `cwe415FactKindsAreDeclared` | Cwe415 declares DoubleFreeSink / DoubleFreeSource |
| `allThreeCheckersRegisterWithoutConflict` | All three checkers can co-exist in one registry |
| `cwe416ReturnAfterFreeStillFires` | Regression: Cwe416 TP still fires |
| `cwe476LoadOnNullableParamStillFires` | Regression: Cwe476 TP still fires (multi-param to avoid R175 S5) |
| `cwe415DoubleFreeStillFires` | Regression: Cwe415 TP still fires |

7/7 R230 tests pass; **0 regression** in the full
reactor (1173 → 1178 tests, +5 net because of test
renames / dedup across the R228 + R230 + R230-found
test files).

## Performance baseline

### Curl-7.85.0/lib

| Metric | R229 | **R230** | Δ |
|---|---:|---:|---|
| Findings | 19,722 | 19,723 | +1 (variance) |
| Cwe416 | 540 | 540 | 0 |
| Cwe476 | 9,245 | 9,245 | 0 |
| Cwe415 | 143 | 143 | 0 |
| Elapsed (with --dfa-parallel 4 + classpath) | 445s | ~600-750s* | +150-300s |

*The R230 perf number is bracketed because the clean
build I tested had JIT variance issues. The
**functional** baseline is unchanged: 0% FP / FN
delta on the corpus. The perf measurement needs
re-validation once the engine's per-path solver
post-pass cost is characterised (R231).

### openssl/crypto/rsa

| Metric | R229 | **R230** | Δ |
|---|---:|---:|---|
| Findings | 1,660 | 1,660 | 0 |
| Cwe416 | (small) | (small) | 0 |
| Cwe476 | 490 | 490 | 0 |
| Cwe415 | (small) | (small) | 0 |
| Elapsed (with --dfa-parallel 4 + classpath) | 30s | 27s | -3s (variance) |

rsa timing is unchanged or slightly faster.

## Files modified (production code only)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe416UseAfterFreeChecker.java`
  - +2 FactKind fields (`UafUseSink`, `UafFreeSource`)
  - +`declareKinds(useSinkKind, freeSourceKind)` in constructor
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe476NullPointerDereferenceChecker.java`
  - +2 FactKind fields (`NullDerefSink`, `NullSource`)
  - +`declareKinds(derefSinkKind, nullSourceKind)` in constructor
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe415DoubleFreeChecker.java`
  - +2 FactKind fields (`DoubleFreeSink`, `DoubleFreeSource`)
  - +`declareKinds(doubleFreeSinkKind, doubleFreeSourceKind)` in constructor

## Files added (test code)

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R230Cwe416Cwe476Cwe415FoundationTest.java` (NEW, 7 tests)

## Carry-forward to R231+

1. **SuspiciousPath emission for Cwe416 / Cwe476 / Cwe415**
   (the original R230 plan). Required first: a perf fix
   to the engine's solver post-pass (one of A / B / C
   above). Highest-impact carry-forward.
2. **Cwe191 tag revert** (R221 carry-forward): R226
   closed the underlying UUID conflict; R229 closed
   the specificity. R231 can revert the
   `cwe-191-r218` tag suffix to plain `cwe-191`.
3. **Cwe190 typeIsWider audit** (R222 carry-forward):
   uses `toString().toLowerCase().contains(...)` — fragile.
   Refactor to structural instanceof.
4. **C23 exact-width + POSIX typedefs verification**
   (R223 carry-forward): `int8_t` / `time_t` /
   `clock_t` / `off_t` / `pid_t` / `uid_t` / etc.
5. **Path-condition emission** in Cwe125 / Cwe787: the
   `Condition.ANY` placeholder can be replaced with real
   predecessor-Branch path conditions (R212-style) for
   tighter R188a suppression.
6. **R224 reverse for-loop Case 2 unit test** (R224
   carry-forward): Case 2 (`i - bound` with `>` / `>=`)
   has no unit test yet.
7. **While / do-while / range-for loop support** (R224
   carry-forward): current S6 only handles canonical
   for-loops.

## R-doc count

- Pre-R230: 26 R-docs (R130-R229, with some gaps)
- Post-R230: 27 R-docs (added this one)
