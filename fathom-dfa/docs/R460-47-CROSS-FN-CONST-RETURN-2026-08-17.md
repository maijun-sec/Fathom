# R460-47 — cross-function constant return-value propagation (2 → 1 FP on CWE-121 s01)

**Date**: 2026-08-17
**Project**: fathom-dfa
**Sweep**: `R46043ConnectSocketSweep` (56 files, CWE-121 s01 connect_socket)
**Unit test**: `R46047CrossFunctionConstTest` (2 tests, both pass)
**Output**: `D:/work/tmp/r46043-connect-socket.txt`

## Goal

R460-46 (2026-08-17) reduced the CWE-121 s01 connect_socket
FP count from 23 to 2 — the `Array(CHAR, 0)`
parser-limitation fix. The 2 remaining FPs were both
in `goodG2B` functions that called a helper:

```c
static int goodG2BSource(int data) {
    data = 7;            // constant
    return data;         // returns the constant
}
...
static void goodG2B() {
    int data = -1;
    data = goodG2BSource(data);   // data = 7
    if (data >= 0) {
        buffer[data] = 1;         // data = 7, buffer[10] → in-bounds
    }
}
```

The OOB check was firing because the def chain for
`data` (the index of `buffer[data]`) stopped at the
`Call` (`data = goodG2BSource(data)`) and never
propagated the constant 7 from the callee. The
Z3 query `data >= 10 AND ...` with no constant
bound on `data` was satisfiable, so the FP fired.

R460-47 teaches the OOB checker to look up the
callee's return value when the def chain reaches a
Call.

## Root cause (def chain stops at Call)

`OutOfBoundsChecker.resolveIndexConst` walks the
def chain to constant-fold the index:

- `Assign` (e.g. `data = call_N`) → recurse into
  the source `call_N`
- `BinaryOp` (e.g. `i + 1`) → fold if both sides
  are constant
- `Cast` / `UnaryOp` → recurse / fold

`Call` was not handled. R460-45 added a Call branch
to `findSingleDefForVarOOB` so the walker could SEE
that the def was a Call, but the walker still didn't
know what value the Call returned.

For the `goodG2BSource` callee:
- Return value: `data` (a TacVar)
- Def of that `data` in the callee: `data = 7`
  (Assign from TacConst)

The constant 7 is reachable from the callee's
return via a single Assign hop, but the caller's
def-chain walker doesn't have access to the
callee's body.

## Fix

### 1. Build a `calleeByName` map at `initEngine` time

R460-47 overrides `initEngine(CheckerContext)` in
`OutOfBoundsChecker` to iterate the call graph and
build a `name → TacFunction` map. The map is keyed
by both the full symbol (e.g. `goodG2BSource/0`)
and the bare name (e.g. `goodG2BSource`) so any
of the three callee-sig forms produced by the TAC
builder (canonical, bare-name, FQN) hits.

The map is a `static` field on the OOB checker
because `resolveIndexConst` (the entry point of
the fix) is itself `static` — making the map
instance state would require threading it
through every def-chain walk. The map is cleared
at each `initEngine` call (once per analysis) so
per-program isolation is preserved.

### 2. New `extractConstantReturnValue` helper

`extractConstantReturnValue(callerFn, call)`
extracts the constant return value of a Call's
callee:

1. Resolve the callee via `lookupCallee(name)`.
2. Find the **first non-empty** Return in the
   callee's blocks. (The TAC builder emits an
   implicit fallthrough `return;` after explicit
   returns, so the LAST return is usually empty.
   The Juliet `data = 7; return data;` pattern
   has the explicit return FIRST.)
3. If the return value is a TacConst, return it
   directly.
4. If the return value is a TacVar, look up its
   def in the callee. If the def is an Assign
   from TacConst, return the constant.

The helper is conservative: only Assign + TacConst
in the callee is supported. Anything more complex
(BinaryOp, recursive Call, conditional return) returns
null (no propagation). The bad cases
(e.g. `badSource` which returns `recvResult`) return
tainted non-constant values, so propagation doesn't
fire and the OOB check correctly retains the TP.

### 3. Wire into `resolveIndexConst`

`resolveIndexConst` is the OOB checker's def-chain
walker. When an Assign's source is a TacVar whose
def is a Call, the new code calls
`extractConstantReturnValue` and, if a constant is
returned, returns a `TacConst` with that value. The
rest of the OOB check (the constant fast path, the
Z3 query, the `isSymbolicIndexBounded` drop) sees
the constant and the access is correctly suppressed.

The fix uses `findSingleDefForVarOOB` (extended
in R460-45 to recognise Call defs) rather than the
narrower `findSingleDef` (which only matches
Assign/UnaryOp/BinaryOp/GEP/Cast).

## Final results

CWE-121 s01 connect_socket sweep (56 files):

| Round | bad TP | goodG2B FP | goodB2G FP | Total FP files |
|---|---|---|---|---|
| Pre R460-46 (post R460-45) | 50 |  2 | 21 | **23** |
| R460-46 (post-fix)         | 33 |  2 |  0 | **2** |
| **R460-47 (post-fix)**     | 33 |  **1** |  0 | **1** |

**Net: -1 goodG2B FP file** (file 42 goodG2B is now
correctly suppressed). The 1 remaining FP is file
61 (`_61a.c`), where the callee is in a SEPARATE
file (`_61b.c`). The `calleeByName` map is built
from the current file's call graph + store, so
cross-TU callees are not visible. R460-48+ candidate.

### Per-file detail

| File | goodG2B fires (Pre R460-47) | goodG2B fires (Post R460-47) | Δ |
|---|---|---|---|
| connect_socket_42.c (helper in same file) | 2 | 0 | -2 ✓ |
| connect_socket_61a.c (helper in 61b.c) | 2 | 2 | 0 (cross-TU) |

### Test counts

- R460-47: 2 new tests (file 42 goodG2B fires 0;
  `calleeByName` map has ≥5 entries after file 42 run)
- Pre-existing R460* tests: 251 pass
- **Total R460***: 253 pass, 2 pre-existing `@Disabled`,
  0 failures, 0 errors

## Files changed

- **EDIT** `src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - `initEngine(CheckerContext)` — new override that
    builds the `calleeByName` map (~30 lines)
  - `lookupCallee(String)` — new helper, looks up
    TacFunction by name in the map (~15 lines)
  - `extractConstantReturnValue(TacFunction, Call)` —
    new helper, extracts constant return value
    (~50 lines)
  - `resolveIndexConst` — extended to call
    `extractConstantReturnValue` when the def chain
    reaches a Call result (~25 lines)
  - `calleeByName` — new `static` field (~5 lines)
- **NEW** `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R46047CrossFunctionConstTest.java`:
  - 2 unit tests, ~7 KB
- **RENAME** `R46047CalleeDumpTest.java` →
  `R46047CalleeDumpTest_old.java.txt` (diagnostic
  reference, not compiled)
- **NEW** `R46047CharArraySizeSweep.java` —
  multi-dir CHAR_ARRAY_SIZE sweep tool (~6 KB,
  26,476 files across 5 CWE dirs)

## Cross-cutting lessons (R460-47)

1. **"First non-empty Return" matters.** The TAC
   builder emits an implicit fallthrough
   `return;` (no value) AFTER explicit
   `return X;` instructions, to handle the
   `void` function case. The naive
   "find the last Return" lookup picks the
   implicit fallthrough, not the explicit
   return. The fix: prefer the EARLIEST return
   with a value. **Lesson: when a "find the X"
   loop iterates TAC IR, check for empty
   sentinels before trusting the position-based
   answer.**

2. **Static vs instance state for cross-cutting
   helpers.** `resolveIndexConst` is static (it
   doesn't have access to the OOB checker's
   instance state). The new `calleeByName` map
   needed to be reachable from a static method.
   Making it static (cleared at each
   `initEngine`) is cleaner than threading an
   instance reference through every def-chain
   walk. **Lesson: when a helper is static, the
   data it depends on is either a parameter or
   a static field. Choose static field when
   building the data is expensive and the field
   is naturally per-analysis (cleared at
   initEngine).**

3. **`findSingleDef` vs `findSingleDefForVarOOB`
   matter.** The narrower `findSingleDef`
   matches only Assign/UnaryOp/BinaryOp/GEP/Cast;
   the broader `findSingleDefForVarOOB` (extended
   in R460-45) also matches Call. R460-47 uses
   the broader one because the def chain now
   needs to reach Calls. **Lesson: when the def
   chain crosses new instruction kinds, audit
   which `find*Def` helper is in scope. R460-45
   unlocked Call visibility; R460-47 actually
   uses it.**

4. **The 1 remaining FP is cross-TU.** File 61's
   callee is in 61b (a different file in the
   same Juliet test family). The
   `calleeByName` map is built from the current
   file's call graph + store, so cross-file
   callees are not visible. R460-48+ can extend
   the map to include cross-TU callees via the
   `GlobalTACStore`, which is TU-spanning. The
   fix is one line: `ctx.store().allFunctions()`
   instead of `ctx.callGraph().allFunctions()`.
   Estimated 1-2 hours.

## Remaining work (R460-48+ candidates)

- **R460-48** (cross-TU callee lookup, deferred):
  the 1 remaining goodG2B FP is file 61 where
  the callee is in a different file. Extend the
  `calleeByName` map to include cross-TU
  callees via the `GlobalTACStore` (which is
  TU-spanning). 1-2 hours.
- **R460-49** (TAC builder macro expansion,
  deferred): the root cause of `Array(CHAR, 0)`
  in CWE-121/122/124/126/127 is that the TAC
  builder doesn't preprocess `#define`. R460-46
  works around it by returning UNKNOWN_BOUND
  for zero-length types; R460-49 would
  preprocess `#define` constants so the type
  carries the actual array length. Larger
  task (C preprocessor has 100+ corner cases).
- **R460-50** (broader cross-fn taint flow,
  deferred): the R460-45 + R460-47 fixes are
  for the OOB check. The taint check (parallel
  path) needs similar cross-function
  propagation. R5+ scope item.
- **R460-51** (R460OOBShadowChecker /
  R460OOBProductionChecker path-condition
  wiring, deferred): the new shadow/production
  checkers (R460-23/24) don't have
  `extractCallResultBounds` or
  `extractConstantReturnValue` wired in. R460-51
  candidate: lift the helpers to a shared
  utility class so all OOB-style checkers
  benefit.
