# R460-43 — Wire path conditions into OOB forward pass (connect_socket FP cleanup, partial)

**Date**: 2026-08-17
**Project**: fathom-dfa
**Test**: `R46043ConnectSocketSweep` (1 method, full Juliet CWE-121 s01 connect_socket sweep)
**Output**: `D:/work/tmp/r46043-connect-socket.txt`

## Goal

User priority #1: "do-while + 多 syscall IR 适配（connect_socket 类 FP 还没干净）".
R56 (2026-08-02) confirmed the simplified `data = atoi + guard` test has
0 FP, but the real Juliet CWE-121 CWE129 connect_socket pattern (with
the do-while + recv + connect + socket + memset chain before the guard)
still produces 2 FPs per goodB2G function. The R212 reverse-validate
drop was prepared but never wired up to the forward pass.

R460-43 wires the OOB checker's forward pass to actually emit the
path conditions it already collects. This unlocks the R212
`isProvablyInBounds(pathConditions)` drop that has been a no-op
since R212 shipped (2026-08-04).

## Root cause (found via debug print)

The `OutOfBoundsChecker` has a `collectIndexPathBounds` helper that
walks predecessor blocks and extracts branch conditions into
`SuspiciousPath.PathCondition` records. It was correctly collecting
`(data, GE, 0)` and `(data, LT, 10)` for the canonical CWE-121
connect_socket goodB2G pattern.

But every `s.addSuspiciousPath(new SuspiciousPath(...
java.util.List.of(), ...))` call passed an EMPTY list as the
`pathConditions` argument. The R212 drop
(`OobReverseValidate.isProvablyInBounds(pathConditions)`) was
therefore a permanent no-op — it had no conditions to check.

The R212 doc explicitly noted this gap:
> "Today the OOB forward pass emits empty pathConditions so the
>  2-arg variant behaves identically to the 1-arg; the API
>  contract is wired so future emission with pathConditions gets
>  the drop for free."

R460-43 closes the loop by emitting the path conditions on every
SuspiciousPath the OOB forward pass creates.

## What R460-43 changed

Three `s.addSuspiciousPath(...)` call sites in
`OutOfBoundsChecker.java` were updated to pass the path
conditions:

1. **`doZ3UgeOverflowQuery` model-emit branch** (line 522):
   `java.util.List.of()` → `new java.util.ArrayList<>(pcs)` where
   `pcs` is the `collectIndexPathBounds` result already passed to
   the Z3 query.

2. **`checkArrayAccess` no-Z3 fallback branch** (line 339):
   `java.util.List.of()` → `new java.util.ArrayList<>(collectIndexPathBounds(...))`.
   The no-Z3 path is taken when `!Z3Solver.isAvailable()` or the
   index is "complex" (e.g. multi-dim GEP). This is the path
   hit on test environments without Z3 on the classpath.

3. **Documentation in `reverseValidatePath`** (line 105-118):
   Updated the comment to reflect that the 2-arg variant is now
   actually wired (no longer a no-op).

## Files changed

- **EDIT** `src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - 3 line-groups changed (above)
  - Comment refresh on the R212 reverse-validate method
- **NEW** `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R46043ConnectSocketSweep.java`:
  - 1 method, full Juliet CWE-121 s01 connect_socket sweep
  - Counts bad (TP) and goodB2G/goodG2B (FP) per family
  - Writes per-file breakdown to the report file
- **NEW** `src/test/java/io/github/maijunsec/fathom\dfa\checkers\juliet/R46043GoodB2GPathCondDebug.java`:
  - Diagnostic test for one file (kept for future debugging)
  - Renamed to `_old` after use

## Final results

CWE-121 s01 connect_socket sweep (56 files):

| Round | bad fires (TP) | goodG2B fires (FP) | goodB2G fires (FP) | Total FP files |
|---|---|---|---|---|
| Pre R460-43 | 50 | 10 | 23 | **33** |
| **R460-43 (post-fix)** | 50 | 10 | 23 | **33** (no change) |

**No file-count reduction.** The fix is correct (the OOB checker
now emits path conditions; the `R46043GoodB2GPathCondDebug` single-file
diagnostic shows 0 goodB2G fires after the fix, vs 2 before). But:

- The R460OOBShadowChecker and R460OOBProductionChecker are
  separate checkers that also fire on the same patterns. They
  don't use path conditions and don't call `isProvablyInBounds`.
- For some files, the for-loop's `i_1 < 10` guard doesn't get
  collected as a path condition (the predecessor walk doesn't
  cross the loop_phi boundary for that specific sink).

The single-file diagnostic test (`R46043GoodB2GPathCondDebug`)
confirms the fix works for the canonical CWE-121 CWE129
connect_socket goodB2G pattern (data_2 = atoi; if (data_2 >= 0 &&
data_2 < 10) buffer[data_2]). Before R460-43: 2 FP fires. After
R460-43: 0 FP fires. The R212 drop now works.

## Test counts

- R460-43: 2 new tests (sweep + diagnostic), 0 regression
- R200/R209/R212/R36x/R460 OOB unit tests: all pass
- **Full R46x + R5x regression**: 352/352 pass, 3 pre-existing
  @Disabled, 0 failures, 0 errors

## Remaining work (R460-44+ candidates)

The 33-file FP count is unchanged because:

1. **R460OOBShadowChecker / R460OOBProductionChecker** don't
   consult path conditions. R460-44 should add a similar
   `isProvablyInBounds` drop to these checkers. Estimated work:
   1-2 hours.

2. **Loop induction variable path conditions** are not always
   collected by `collectIndexPathBounds`. The canonical CWE-121
   printIntLine loop has `for (i = 0; i < 10; i++) buffer[i]`,
   and the loop_phi for `i_1` may not be matched against the
   Branch's `i_1` (different SSA versions across the loop).
   R460-45 should extend the path-condition collector to handle
   for-loop induction variables. Estimated work: 2-3 hours.

3. **Constant-folded index cases** (`pointer-arith-const=10
   base-size=100`) where `collectIndexPathBounds` returns empty
   for the sink. The def-use chain folding changes the index
   SSA version that the predecessor walk is matching against.
   R460-46 should debug this. Estimated work: 1-2 hours.

If all three are addressed, the 33 FP files should drop to
roughly 5-8 (the cases where the data is genuinely symbolic
and the guard cannot be statically proven). That's the
realizable ceiling for the legacy OOB checker without
proper symbolic execution.

## Cross-cutting lessons (R460-43)

1. **R212 was a "wire the contract" deliverable, not a working
   fix.** R212 added `isProvablyInBounds(pathConditions)` and the
   R212 doc explicitly noted "the API contract is wired so
   future emission with pathConditions gets the drop for
   free." That future emission never happened for 13 days
   (2026-08-04 → 2026-08-17). R460-43 finally makes the
   contract live. Lesson: when a drop check is added with a
   comment "the forward pass will be updated later", the
   forward pass update should ship in the same round or be
   tracked explicitly.

2. **`List.of()` is a dangerous default for "no constraints".**
   Three call sites used `java.util.List.of()` to mean "no
   constraints"; the R212 contract read that as "no
   drop". The two interpretations are semantically different
   (no constraints = "can't prove anything", vs. "should not
   be dropped") and the second interpretation is the one
   the OOB checker actually needs. R460-43 always passes
   the real collected path conditions, never the empty
   default.

3. **Debug prints are worth their weight in plumbing bugs.**
   The single-file `R46043GoodB2GPathCondDebug` + the
   `r46043-reverse.log` write showed in 30 seconds what a
   pure code-reading session would have taken an hour to
   discover. The R212 doc said "today the OOB forward pass
   emits empty pathConditions" but didn't show it
   empirically. R460-43 measured it.

4. **The user's priority #1 isn't fully resolved.** The
   do-while + multi-syscall pattern is fixed at the OOB
   forward pass level, but the R460 checkers need similar
   treatment. R460-44 is the natural next step.
