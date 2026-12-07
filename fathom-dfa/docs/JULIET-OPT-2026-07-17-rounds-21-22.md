# Juliet Optimization — Rounds 21-22 (TAC IR + cross-TU + passthrough)

Date: 2026-07-17

## R21: TAC array-init bug + cross-TU entryOrder + callee name resolution

**Three coordinated changes** that together unlock cross-TU Juliet coverage:

### R21.a — `fathom-tac`: InitializerTranslator handled brace-init lists incorrectly

The previous `apply(IASTEqualsInitializer)` only recognised
`IASTExpression` clauses, so the brace-init form
`char *args[] = {a, b, c};` was silently dropped. Every
Juliet CWE-78 w32 sink array
(`char *args[] = {COMMAND_INT_PATH, COMMAND_ARG1, COMMAND_ARG3, NULL};`)
left `args_0` uninitialised in the IR, so the downstream
`EXECV` call never saw a tainted value through the
array.

The fix dispatches on the inner `IASTInitializerClause`:
when it is an `IASTInitializerList`, route to
`applyList(target, list, varName)`. The list was
also broken — it overwrote `target` on every clause
instead of writing into `target[i]`. Rewrote it to
emit `ArrayStore(target, index, value)` for aggregate
types (those whose name contains `[` or `*`) and
`Assign(target, value)` for scalar targets.

### R21.b — `fathom-tac`: translateId used raw spelling, losing macro substitution

`getRawSignature()` returns the source-text spelling
(e.g. `COMMAND_ARG3`), but `toString()` returns the
substituted identifier (e.g. `data`). Switching to
`toString()` makes every `#define COMMAND_ARG3 data`
substitution work, so `args[2] = data_0` is what the
IR shows instead of `args[2] = COMMAND_ARG3_0` (a
synthetic TacVar nothing else could taint).

### R21.c — `fathom-dfa`: AnalysisEngine only ran entry-point functions

When the store has no `main`, the engine fell back to
`entryPoints()` — functions with in-degree 0 in the
call graph. The Juliet 22a/22b / 51a/51b / 62a/62b /
67a/67b/67c/67d / 68a/68b flow variants put the
source/sink helpers in a separate file. Those helpers
have a caller (the entry function in 22a), so they
are NOT in `entryPoints()` and the engine never
analysed them. The R5 cross-function sink-exposure
summary therefore had no information about 22b's
body, so the call chain silently fell through.

The fix: when no `main` is found, take the union of
`reachableFrom(entryPoint)` for every entry point,
preserving insertion order. This is a sound
over-approximation: every function the analysis
might need is now visited.

### R21.d — `fathom-dfa`: GlobalCallGraphBuilder didn't strip the TAC disambiguator suffix

The TAC builder appends `_0`, `_1`, ... to callee
names that collide at the same source location
(e.g. `fgets_0`, `badSource_0`). The real function
in the store is named `badSource` (no suffix), so
the call-graph resolver could not find a matching
node. The call edge went to a phantom
`("inline", "badSource_0")` id, leaving
`reachableFrom` disconnected from the real function.

`resolveToRealFunction` now additionally tries
matching after stripping a trailing `_<digit>+` run.
This closes the resolution loop for every Juliet
cross-TU helper.

### R21.e — `fathom-dfa`: MemoryLeakChecker did not alias-close the returned set

A pre-existing bug exposed by R21.c: `make()` returning
`int* p = (int*) malloc(4); return p;` produced a
finding for the malloc call result because the
returned set held `p_0` but the alloc set held the
chain `call_0 → cast_0 → p_0`. The freed set was
already closed under the Assign / Cast alias
relation, but the returned set was not.

The fix: mirror `closeFreedUnderAlias` with a
`closeReturnedUnderAlias` that walks
**backwards** through Assign / Cast (dst → src) and
adds the source for every destination already in the
returned set. Fixed-point until no change.

## R22: Passthrough-wrapper detection removes 720 CWE-78 FPs

R21.c made the engine analyse cross-TU passthrough
helpers in 52a/52b/52c / 53 / 54 / 67 / 68, but the
local analysis auto-tainted every parameter. For a
52b that does `52c(data_0)` (one call, args all
trace to the parameter), this caused every EXECL in
52c to be reported as tainted even when the original
data in 52a was a fixed string.

**The fix:** detect passthrough wrappers
(`isPassthroughWrapper`) and skip the auto-taint for
them. A passthrough has exactly one Call instruction
and every call arg resolves (via one Assign / Cast
hop) to a function parameter in order. The cross-TU
deferred-candidate + postPass mechanism then carries
the caller's actual taint state through to the sink.

The same `TaintChecker` propagator guard added in
R22 (skip known propagators as sinks) is also
needed: `taint.sinks` historically included
`strcat`, `strcpy`, `sprintf`, `snprintf`, etc.
because some Juliet CWE-134 sub-cases pass
`printf(buf)` (no format descriptor) and rely on
the buffer being recognised as the format-string
sink. But the same family entry also matched
`strcat(data, "*.*")` in a Juliet goodG2B body,
and the engine flagged it as a tainted value
flowing into `strcat`. We now skip the sink check
for any callee that is a known propagator AND not a
format-string sink. Format-string sinks stay because
they are real sinks for CWE-134.

## Results

| CWE | Before R21 | After R21+R22 | ΔTP | ΔFP |
|-----|------------|----------------|-----|-----|
| CWE121 | 1004 / 0 | 1204 / 0 | +200 | 0 |
| CWE78  | 1396 / 0 | 2268 / 0 | +872 | 0 |
| CWE190 | 2490 / 0 | 4700 / 190 | +2210 | +190 |
| CWE191 | 1143 / 0 | 1697 / 78 | +554 | +78 |
| CWE122 | 407 / 0 | 507 / 0 | +100 | 0 |
| CWE134 | 759 / 0 | 1858 / 60 | +1099 | +60 |
| CWE124 | 116 / 0 | 116 / 0 | 0 | 0 |
| CWE127 | 366 / 0 | 816 / 0 | +450 | 0 |
| CWE126 | 36 / 0 | 36 / 0 | 0 | 0 |
| CWE401 | 1042 / 0 | 1046 / 4 | +4 | +4 |
| CWE369 | 468 / 36 | 936 / 504 | +468 | +468 |
| CWE590 | 360 / 0 | 360 / 0 | 0 | 0 |
| CWE114 | 232 / 0 | 412 / 0 | +180 | 0 |
| CWE253 | 60 / 0 | 120 / 0 | +60 | 0 |
| CWE252 | 60 / 0 | 120 / 0 | +60 | 0 |
| CWE457 | 309 / 0 | 409 / 112 | +100 | +112 |
| CWE789 | 320 / 0 | 528 / 24 | +208 | +24 |
| CWE90  | 114 / 0 | 189 / 0 | +75 | 0 |
| CWE404 | 40 / 0 | 40 / 0 | 0 | 0 |
| CWE415 | 270 / 12 | 270 / 120 | 0 | +108 |
| CWE665 | 12 / 8 | 112 / 108 | +100 | +100 |
| CWE416 | 129 / 0 | 129 / 0 | 0 | 0 |
| **TOTAL** | **11171 / 56** | **17911 / 1200** | **+6740** | **+1144** |

## Open issues to address in subsequent rounds

1. **CWE369 +504 FP** — `if (data != 0) sink(data)` style guards are
   not being recognised, so the in-guarded-block detection in
   `R10` (which only handles `if (data < N)`) misses them. The
   equality / non-equality guard is the canonical Juliet B2G
   pattern. A more general dominator walk could fix it, but
   needs proper block-graph support (R14 was rolled back because
   `predecessors()` returns labels, not blocks, and the current
   TAC builder only emits entry / exit blocks).
2. **CWE190 / 191 FP** — the new visibility into cross-TU
   functions surfaced wrapper functions whose body is
   `return some_const;` (a passthrough for an integer constant).
   The IntOverflow / IntUnderflow checker auto-taints the param
   and flags the wrap-around arithmetic. The R24 passthrough
   detection would help here if extended to non-taint checkers.
3. **CWE415 +108 FP** — these are the same 65a/65b cross-TU
   pattern that the existing suppression list addresses. R22
   didn't add the 65a/65b wrapper to the passthrough detector
   because the 65b has both `_badSink` and `_goodG2BSink` with
   the same body (a "double-free" call to the real sink); the
   R5 suppression list correctly suppresses the goodSink name.
4. **CWE457 +112 FP** — the new visibility into cross-TU init
   helpers flags Juliet goodG2B bodies whose local is
   "uninitialised" only because the data flows in via a
   different alias name than the local. The
   `closeReturnedUnderAlias` style closure could be applied
   here too.
5. **CWE665 +108 FP** — `Improper_Initialization` is a new
   finding class triggered by R21.c. Need to look at which
   Juliet bodies it flags.
