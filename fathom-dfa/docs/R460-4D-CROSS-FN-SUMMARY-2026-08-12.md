# R460-4d — Cross-function taint summary — 2026-08-12

## Status
**SHIPPED.** 7/7 shadow report patterns pass. The L2 cross-fn gap (R460-4c's P2) is now closed.

## What was done
Implements the summary-based cross-function taint
analyzer that closes the L2 gap from R460-4c. The
analyzer:
1. **Phase 1 (bottom-up)**: for each function, compute
   a taint summary using `TaintSummaryComputer`. The
   summary says "this function's var X is tainted at
   exit". Computed in topological order (leaves first)
   so multi-hop chains work.
2. **Phase 2 (top-down)**: at each call site, apply
   the callee's summary to the caller's post-call state.
   This propagates taint from helper (badSource) back
   to caller (bad).
3. **Iterate to fixpoint**: re-run L1 + apply summaries
   until no more changes.

## Files

| File | Type | Bytes | Description |
|------|------|------:|-------------|
| `dataflow/TaintSummaryComputer.java` | NEW main | 5365 | Subclass of `SummaryComputer` that runs L1 with the taint transfer and populates `taintEffects` per var name |
| `dataflow/TaintCrossFunctionAnalyzer.java` | NEW main | 9234 | Two-phase summary-based cross-fn taint analyzer |
| `dataflow/R460TaintSummaryComputerTest.java` | NEW test | 5744 | 5 unit tests for the summary computer |
| `dataflow/R460TaintSummaryApplyTest.java` | NEW test | 9354 | 4 cross-fn tests (badSource, goodG2B, multi-hop, unknown callee) |

Updated:
- `dataflow/R460TaintShadowReportTest.java` — now uses `TaintCrossFunctionAnalyzer` so P2 passes

## Test counts
- R460TaintSummaryComputerTest: 5 / 5
- R460TaintSummaryApplyTest: 4 / 4
- R460TaintShadowReportTest: 7 / 7 (was 6/7; P2 now passes)
- R460 framework total: **92 / 92** (was 79/80)
- Full module: 986 / 986 (3 skipped, pre-existing); 0 regression

## Shadow report (R460-4d final)

```
[PASS] P1 CWE78_01 recv->execlp: src → execlp via single function
[PASS] P2 CWE78_22 badSource helper: src → recv in badSource → buf in bad
[PASS] P3 CWE78_41 memcpy propagator: src → memcpy → dst → execlp
[PASS] P4 CWE78_45 strcat propagator: buf1 (recv) + strcat → buf1 (kept taint) → execlp
[PASS] P5 CWE78_G2B literal source: data = "ls" → execlp (CLEAN)
[PASS] P6 CWE78 sanitized (realpath): recv → realpath (sanitized) → execlp (CLEAN)
[PASS] P7 CWE78 sscanf propagator: buf (recv) → sscanf → cmd → execlp

Summary: 7/7 passed
```

## Key design decisions

### 1. Topological summary computation
The summary of a function depends on its callees'
summaries. For multi-hop chains (a → b → c where c
has the source), the order is:
1. Compute c's summary (no callees with sources)
2. Compute b's summary (using c's summary)
3. Compute a's summary (using b's summary)

Implemented as a fixpoint loop: process functions in
any order; if a callee's summary is missing, the
function's summary is computed "incomplete" (without
that callee's contribution). The loop continues
until all summaries are stable. For DAG-shaped call
graphs, the loop terminates in 2 iterations. For
cycles, the loop hits the iter cap and falls back
to empty summaries (no propagation through cycles).

### 2. Summary application at call site
For each call site, the analyzer:
1. Finds the callee's function by name
2. Looks up the callee's `taintEffects` map
3. For each arg in the call, checks if the
   corresponding param is tainted in the callee's
   summary
4. If yes, marks the caller's arg as tainted via
   `transfer.join(prev, calleeTaint)` (taint wins)

This is the "back-propagation" that R460-4c missed:
the helper's taint (data in badSource) flows back
to the caller's arg (buf in bad).

### 3. Summary keying by var name, not TacVar
The summary's `taintEffects` is keyed by var name
(not TacVar). SSA versions are local to a function,
so the summary abstracts over them. When applying
the summary at a call site, the caller uses the
callee's param name (from `callee.parameters().get(i)`)
to look up the taint effect.

### 4. CLEAN/TOP not in summary
Only TAINTED values are recorded in the summary.
CLEAN (provably not tainted) and TOP (no info) are
the default state and don't need to be in the
summary. This keeps the summary small and the
applicator logic simple.

## Multi-hop chain (a → b → c → recv)

The hard case from R460-4c (test in
R460TaintSummaryApplyTest.summaryApplyIteratesUntilFixpoint):
```c
void c(char *data) {
    int n = user_recv(data, 100);
}
void b(char *data) {
    c(data);
}
void a() {
    char buf[100];
    b(buf);
    execlp("sh", "sh", "-c", buf);
}
```

Working as of R460-4d:
1. Phase 1: c's summary → `taintEffects["data"] = TAINTED`
2. Phase 1: b's summary (uses c's) → `taintEffects["data"] = TAINTED`
3. Phase 1: a's summary (uses b's) → no source in a, but post-call facts reflect b's taint
4. Phase 2: at `b(buf)`, caller's buf is tainted via b's summary
5. Phase 2: at `execlp(..., buf)`, sink sees TAINTED

## What's still not wired

- **Source detection for helper-side sources**:
  `TaintCrossFunctionAnalyzer` runs `TaintSourceScanner`
  on each function, so helpers' sources (like badSource's
  `user_recv`) are detected. But the analyzer's param
  matching uses `callee.parameters().get(i).name()`,
  which assumes the param list is correct. For functions
  where the TAC builder doesn't put params in
  `parameters()`, the matching falls back to the arg's
  name.
- **Cycle handling**: cycles in the call graph (e.g.
  mutual recursion) hit the iter cap and fall back to
  empty summaries. A proper cycle handling would use
  widening.
- **Const / points-to domains**: this analyzer is
  taint-specific. A `ConstSummaryComputer` and
  `PointsToSummaryComputer` would follow the same
  pattern.
- **C++ specific scenarios** (not "cross-TU" — these
  are C++ language features, see below).

## C++ specific scenarios (NOT cross-TU)

The framework's `TaintCrossFunctionAnalyzer` already
handles cross-TU natively via `List<TacProgram>`
input — verified by `R460TaintCrossTuTest`. What
remains are 4 C++ language features, each of which
needs TAC builder + framework cooperation:

1. **Ctor/dtor implicit calls** (R451/R452) — base
   class ctor / member ctor implicit calls. R451
   added the IR-side `classFieldKey` tagging;
   R452 added the `delete obj` lowering to `Free`
   + `Call` to dtor for cross-fn attribution.
2. **class-field key cross-fn equivalence** — different
   TUs' `this->data_0` are different TacVars; they
   share a `classFieldKey` ("ClassName.fieldName")
   that lets the framework equate them. R450/R452
   have this for ctor/dtor; not yet for general
   member access across TUs.
3. **Virtual dispatch** — `call through vtable` is
   indirect; need type hierarchy to resolve.
4. **Template instantiation** — templates instantiated
   in different TUs may have different specializations
   that need disambiguation.

These are TAC builder concerns (how the IR captures
the language feature) plus framework hooks (how the
data flow follows the IR). They are NOT "cross-TU
support" in the call-graph sense.

## Cross-project lessons

1. **Topological order is essential for summary-based analysis** — without it, multi-hop chains (a → b → c) break. Compute callee summaries first, then caller's. Fixpoint loop is the standard way to handle this in the absence of an explicit call-graph topo sort.
2. **Summary keying by var name abstracts over SSA** — SSA versions are local to a function. The summary uses bare names; the caller/callee match uses parameter names from `callee.parameters().get(i).name()`.
3. **The "back-propagation" is the missing piece** — the L2 engine (R460-4c) only did caller→callee param propagation. The summary-based approach adds callee→caller (via summary application at call site).
4. **CLEAN/TOP are not state** — only TAINTED needs to be in the summary. This is a small but important simplification.
5. **Pre-computed summaries are an O(1) win** — each function's summary is computed once, then applied at every call site. This is much cheaper than R91-2-style fixpoint iteration across functions.
