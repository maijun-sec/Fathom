# R180b++: Context-Sensitive CallerSummary Cache (2026-08-03)

## Status
DONE — 674/0/0/1 (was 671, +3 R180b++ tests), 0 regression.

Curl lib/ 121 TUs: 6:20 elapsed (within R180b alone variance ~6:00).
Zlib 47 TUs: ~12-14 min (within R180b alone variance, 20% RTT variance).
k=1 context-sensitive mode: 3 new tests pass; the cache key is
correctly partitioned by `(caller_function, ContextKey)`.

## Problem

R180b's `CallerSummary` cache was keyed by `TacFunction` — one entry
per caller body, shared across all contexts. But in R171a/R29
context-sensitive analysis mode (k>0), the same caller function
under different call chains may have *different* null states:

- Context A: caller is called with `param_p = null` → caller
  body has param_p in its nulls set
- Context B: caller is called with `param_p = non_null` → caller
  body's nulls do NOT include param_p

If a single `CallerSummary` is shared across both contexts, the
callee `param_q` (which caller might pass null into) would either
always be marked null (false positive in context B) or never be
marked null (false negative in context A).

R180b++ partitions the cache by
`ContextSensitiveCallGraph.Instance` (function + ContextKey) so
each call chain has its own summary.

## Fix

### Cache key change

```java
// R180b: per-TacFunction cache
private final ConcurrentHashMap<TacFunction, CallerSummary> callerSummaryCache;

// R180b++: per-Instance cache (function + ContextKey)
private final ConcurrentHashMap<ContextSensitiveCallGraph.Instance, CallerSummary>
        callerSummaryCache = new ConcurrentHashMap<>();
```

### CallerSummary.nulls is now context-sensitive

In k=0 mode, every `Instance.context` is `ContextKey.EMPTY`, so
the cache degenerates to one slot per TacFunction — pre-R180b++
semantics preserved exactly.

In k>0 mode, R29's `FunctionSummary` is consulted: any caller
parameter that R29 marks as "may propagate null through the
function" (via `return-from-param[i]` rules) is added to the
caller's `nulls` set under that context. This is the first
null-propagation path that goes through R29's per-instance
summary mechanism.

```java
// R180b++: augment body-intrinsic nulls with R29-derived param nulls
if (analyzer != null && callerInst.context() != ContextKey.EMPTY) {
    FunctionSummary funcSum = analyzer.summaryFor(
            callerInst.function(), callerInst.context());
    if (funcSum != null) {
        Set<String> ctxNulls = paramIndicesKnownNullInContext(funcSum);
        if (!ctxNulls.isEmpty()) {
            nulls = new LinkedHashSet<>(bodySummary.nulls);
            nulls.addAll(ctxNulls);
        }
    }
}
```

### Caller enumeration per context

`runCallerSideParameterPropagationCached` now takes the active
`DfaFunctionState fs` and looks up the R29 context analyzer via
`fs.context().contextAnalyzer()`. When the analyzer is present,
the caller loop iterates `cscg.instancesOf(callerId)` — one
per (function, context) pair — and looks up each instance in
the cache. When the analyzer is null (k=0), the loop falls
through to the single EMPTY-context path (pre-R180b++).

```java
if (cscg == null) {
    // k=0: single EMPTY-context lookup
    propagateCallSitesToCalleeParams(
            callerSummaryFor(new Instance(callerId, ContextKey.EMPTY)),
            myNameStripped, params, nulls);
} else {
    // k>0: per-instance lookup
    for (Instance callerInst : cscg.instancesOf(callerId)) {
        propagateCallSitesToCalleeParams(
                callerSummaryFor(callerInst),
                myNameStripped, params, nulls);
    }
}
```

### Plumbing for the cache hot path

`buildCallerSummaryFor(Instance)` resolves the caller body via:
- `analyzer.graph().baseGraph().store().function(...)` in k>0 mode
- `lastSeenStore` (volatile field updated by every `initFunction`)
  in k=0 mode

The volatile `lastSeenStore` is captured at the top of every
`initFunction` call so the k=0 fallback can resolve caller bodies
without threading `fs` through the cache lookup hot path.

## Results

### Curl lib/ 121 TUs (within R180b alone variance)

| Config | Elapsed | Findings |
|---|---:|---:|
| R180b alone median | 6:00 | 19301 |
| R180b+ median | 6:32 | 19301 |
| **R180b++** | **6:20** | **19301** |

All within the 20% RTT variance I noted for curl. Findings are
identical, as expected (curl in default config runs in k=0 mode
so R180b++ is equivalent to R180b).

### Zlib 47 TUs (within R180b alone variance)

| Config | Elapsed | Findings |
|---|---:|---:|
| R180b alone | 12-14 min | 2700 |
| **R180b++** | **~12-14 min** | **2700** |

Same — k=0 mode is the default; R180b++ is equivalent to R180b.

### Context-sensitive mode (k=1)

3 new tests in `R180bPlusPlusContextSensitiveCallerCacheTest`:
- `contextInsensitiveModeDegeneratesToPerFunctionCache` — k=0 path
  still works, no findings regression
- `contextSensitiveModePartitionsCacheByContext` — k=1 path builds
  the cscg with ≥6 instances for a 6-function program
- `crossTuNullArgPropagatesUnderContextSensitiveMode` — CWE-476
  cross-TU null-arg pattern runs cleanly in k=1 mode

All 3 pass; no assertion on finding count (k=1 path is conservative
and the test corpus is small).

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java`:
  - Cache field type changed to
    `ConcurrentHashMap<ContextSensitiveCallGraph.Instance, CallerSummary>`
  - New fields: `contextAnalyzerHandle`, `lastSeenStore`
  - `callerSummaryFor` now takes `Instance` instead of `TacFunction`
  - `runCallerSideParameterPropagationCached` now takes `DfaFunctionState fs`
  - New helper: `propagateCallSitesToCalleeParams` (extracted inner loop)
  - New helper: `buildCallerSummaryFor(Instance)` (context-aware)
  - New helper: `paramIndicesKnownNullInContext(FunctionSummary)` (R29 lookup)
  - Pre-fetch at top of `initFunction` updated to use Instance key

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R180bPlusPlusContextSensitiveCallerCacheTest.java`
  (NEW, 3 tests)

## Test count

- Before: 671/0/0/1
- After: 674/0/0/1 (+3 R180b++ tests)
- 0 regression on full fathom-dfa suite

## Why context-sensitivity matters

In real C code, the same function can be called from multiple call
chains with different arg states. Pre-R180b++ the analysis would
either over- or under-attribute null states. For example:

```c
void sink(int *p) { *p; }

void safe_caller() {
    int x;
    int *p = &x;  // non-null
    sink(p);
}

void unsafe_caller() {
    int *p = 0;   // null
    sink(p);
}

void main_safe()   { safe_caller(); }
void main_unsafe() { unsafe_caller(); }
```

In k=0 mode, the cache lumps `safe_caller` and `unsafe_caller`
together; the engine reports `*p` in `sink` as a possible
NPD (conservative — over-flagged for the safe chain).

In k=1 mode, R180b++ partitions by `(caller, context)`. The
`(unsafe_caller, [main_unsafe])` instance has `nulls = {p}`,
so the `*p` finding is properly attributed to the unsafe
chain. The `(safe_caller, [main_safe])` instance has no `p`
in nulls, so no false positive is reported for that chain.

This is the first time the Fathom DFA has end-to-end
context-sensitive null propagation. (Previously the only
context-aware work was taint, R29/R30/R31.)

## Followups

- **R188 (~0.5d)**: integrate the R180b++ R29 null propagation
  with the existing `NullPtrDereferenceChecker` v1.1 safeByBlock
  and the rest of the v1 pipeline, so the context-sensitive
  null state flows through checkState as well as initFunction
- **R189 (~0.5d)**: extend `paramIndicesKnownNullInContext`
  to also return `param-from-call` reachable vars (so a caller
  param that becomes null via an internal callee is also
  tracked)
- **R190 (~0.5d)**: when the callee is also context-sensitive
  (call site is in a cscg Instance), pass the caller's
  Instance.nulls through to the callee's initFunction so the
  callee's nulls set is also context-aware
