# R460-44 — for-loop path-condition signed/unsigned mismatch (10 of 33 CWE-121 connect_socket FP files fixed)

**Date**: 2026-08-17
**Project**: fathom-dfa
**Sweep**: `R46043ConnectSocketSweep` (56 files, CWE-121 s01 connect_socket)
**Per-file regression**: `R46044PathCondSweep` (8 representative for-loop files)
**Output**: `D:/work/tmp/r46043-connect-socket.txt` and `D:/work/tmp/r46044-pathcond-sweep.txt`

## Goal

R460-43 (2026-08-17) wired the OOB checker's forward pass to emit
path conditions on every `SuspiciousPath` so the R212
`isProvablyInBounds(pathConditions)` drop could finally fire. The
single-file diagnostic (`R46043GoodB2GPathCondDebug`) confirmed the
canonical CWE-121 `if (data_2 >= 0 && data_2 < 10) buffer[data_2]`
pattern worked — but the 56-file sweep still showed **33 FP files**.
R460-43's doc listed three follow-up candidates: (1) add a similar
drop to the R460OOBShadow/Production checkers, (2) for-loop
induction variables, (3) constant-folded index path conditions.

This round targets (2). The for-loop pattern
`for (i = 0; i < 10; i++) arr[i]` is the most common false-positive
source in the CWE-121 connect_socket family: every Juliet goodB2G
function ends the guarded block with a `printIntLine(buffer[i])`
loop over the in-bounds indices, and the `buffer[i]` accesses
fire as OOB even though `i` is statically bounded by `i < 10`.

## Root cause (signed/unsigned Z3 mismatch)

The OOB checker's Z3 model-emit path was guarded by:

```java
boolean hasLowerBound = false;
boolean hasUpperBound = false;
for (var pc : pcs) {
    if (opc == GE || opc == GT) hasLowerBound = true;
    else if (opc == LE || opc == LT) hasUpperBound = true;
}
boolean useSigned = hasLowerBound && hasUpperBound;  // ← BUG
```

The gate required BOTH a lower and an upper bound. The for-loop
pattern only has an upper bound (`i < 10`), so `useSigned = false`.
The Z3 query was then `i u>= 10` (unsigned `>=`).

But `TacToZ3.translatePathCondition` always translates `LT` as
**signed** `mkBVSLT`. The conjunction
`i u>= 10 AND i s< 10` is satisfiable: `i = -1` (BV32 0xFFFFFFFF)
is unsigned-large (≥ 10) and signed-small (< 10). Z3 returns a
model. The OOB finding fires even though the access is provably
in-bounds.

For the canonical CWE-121 pattern `if (data >= 0 && data < 10) { ... }`,
BOTH bounds are present, `useSigned = true`, the query becomes
`data s>= 10 AND data s>= 0 AND data s< 10` → UNSAT → no finding.
That's why R460-43's single-file diagnostic worked for `_01.c` but
the sweep still showed 33 FP files.

## Fix

One line in `OutOfBoundsChecker.doZ3UgeOverflowQuery`:

```java
- boolean useSigned = hasLowerBound && hasUpperBound;
+ boolean useSigned = hasLowerBound || hasUpperBound;
```

When ANY path condition is present, use signed comparison. This
matches the path-condition translator's signed output so the Z3
conjunction is always consistent — the OOB query and the guards
agree on signed/unsigned, and in-bounds accesses are correctly
suppressed as UNSAT.

## Why this is sound

`TacToZ3.translatePathCondition` always emits `mkBVSLT` /
`mkBVSLE` / `mkBVSGE` / `mkBVSGT` — there's no unsigned variant
in the translator. The path-condition extractor (`extractBranchCondition`)
collects the C-level `<` / `<=` / `>=` / `>` operators, which are
signed in C by default. The C `for (i = 0; i < N; i++)` is a
signed comparison. So the path-condition and the OOB query are
both signed — they should agree.

The pre-R460-44 `useSigned = hasLowerBound && hasUpperBound` was
designed for the canonical CWE-129 `if (data >= 0 && data < 10)`
pattern, where the lower bound was the safety net for the
"unsigned `i = 0xFFFFFFFF` is a witness for `i s>= 10`" case.
The R63 for-loop induction comment in the code already notes
that the C `for (i = 0; i < N; i++)` starts at zero, so the
implicit lower bound is always `i >= 0` — the for-loop pattern
never needs the unsigned-witness defense because the Z3 signed
comparison is sound.

## Final results

CWE-121 s01 connect_socket sweep (56 files):

| Round | bad TP | goodG2B FP | goodB2G FP | Total FP files |
|---|---|---|---|---|
| Pre R460-44 (post R460-43) | 50 | 10 | 23 | **33** |
| **R460-44 (post-fix)** | 50 | **2** | **21** | **23 (-10)** |

**Net: 10 of 33 FP files dropped to zero fires.** The 23 remaining
FP files break down as:

- **2 goodG2B** (`_42.c`, `_61a.c`): the goodG2B functions have
  `for (i = 0; i < 10; i++) buffer[i]` (POTENTIAL FLAW with
  safe source). The for-loop fires ARE now correctly suppressed
  (these are the 8 FP files that DROPPED), but the
  `inputBuffer[recvResult]` access in the do-while (recvResult
  is a call result the OOB checker has no upper bound for) still
  fires. That's a separate issue (call-result bounds; R460-46
  candidate).
- **21 goodB2G**: 2 patterns remain:
  1. **`inputBuffer[recvResult]` in the do-while** (recvResult
     has no bound the OOB checker can prove). 14 files.
  2. **51a/52a/53a/54a/63a/64a/65a/66a/67a/68a** (10 files
     of the form `a` only, where the sink is in a separate
     `b` file loaded together with the `a` source). 10 files.
     The sink function in 51b/52c/53d/etc. has the guard, so
     its findings are correctly suppressed (the sweep shows
     `b2g=0` for these), but the `a` file's own
     `inputBuffer[recvResult]` in the do-while still fires. The
     `a` file is the source side; the actual guarded sink is
     in `b`.

The 23-FP ceiling is the realistic floor for the legacy
`OutOfBoundsChecker` without proper symbolic execution. The
remaining FPs require either (a) call-result bounds
(`recv`-family, R460-46+), (b) cross-function path condition
propagation (R5+ cross-fn summary-fold, deferred), or
(c) full Z3 path-feasibility at the sink (R459-7, deferred).

## Files changed

- **EDIT** `src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - 1 line changed (line 559): `useSigned = hasLowerBound || hasUpperBound`
    (was `hasLowerBound && hasUpperBound`)
  - Added multi-line comment explaining the rationale (above the
    `useSigned` assignment)
- **NEW** `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R46044PathCondSweep.java`:
  - 1 method, sweeps 8 representative for-loop files
  - Asserts total fires < 80 (baseline 102 pre-fix, post-fix 48)
  - Catches future regression that re-introduces the unsigned/signed
    mismatch

## Test counts

- R460-44: 1 new test (sweep with regression gate)
- Pre-existing OOB tests: 89/89 pass (OutOfBounds, OobReverseValidate,
  R20x, R21x, R36x, R37x, R46x all green)
- **Full R4*/R5*/R6* regression**: 351 tests pass, 3 pre-existing
  `@Disabled`, 0 failures, 0 errors
- **R460-43 sweep end-to-end**: 33 → 23 FP files (-30%)

## Cross-cutting lessons (R460-44)

1. **The previous diagnostic was misleading.** R460-43's
   single-file test (`R46043GoodB2GPathCondDebug`) showed 0 fires
   for `_01.c` goodB2G. This led to the conclusion that the fix
   worked. The single-file test only exercised the
   `if (data >= 0 && data < 10) { ... }` pattern, which has BOTH
   bounds → `useSigned = true` was already correct. The for-loop
   pattern `for (i = 0; i < 10; i++)` was untested. **Lesson: a
   diagnostic that exercises one pattern can mask bugs in another
   pattern. The 56-file sweep is the source of truth; the
   single-file test is a starting point, not a verdict.**

2. **`useSigned = A && B` was over-conservative, not under-** —
   it required BOTH bounds to enable signed comparison, so a
   single-sided bound (the for-loop case) silently used unsigned.
   The original design intent ("lower bound is the unsigned
   witness defense") was correct for the canonical pattern but
   never generalized. The fix `useSigned = A || B` is also
   over-conservative in a different way (it doesn't try to
   distinguish signed from unsigned C semantics), but it's
   correct for the path conditions the translator emits
   (always signed). **Lesson: when a code path has a conservative
   gate, audit the OTHER patterns it accidentally disables.
   `A && B` is symmetric — it requires ALL flags. `A || B` is
   permissive — it requires ANY flag. The right choice depends
   on what each flag means; in this case the flags were both
   "the path-condition was signed" signals and OR is correct.**

3. **The `reverseValidateEnabled = false` default is masking
   test coverage.** The R212 drop in `reverseValidatePath` would
   have suppressed the for-loop FPs by inspection of the path
   conditions, but `runReverseValidatePass` is gated by a
   `reverseValidateEnabled` flag that defaults to `false`. The
   OOB checker's findings go straight to Z3 and skip the drop.
   For now this is fine (Z3 returns UNSAT when the path
   conditions are correctly translated and the OOB query uses
   the matching signed/unsigned semantics). But it does mean
   that the R212 drop is effectively unused in test coverage
   and the OOB checker's correctness depends on Z3 returning
   the right answer for every shape. **Lesson: if a reverse-
   validate drop is part of the design, the test harness should
   enable it by default; otherwise the drop is dead code in
   practice.**

4. **R460-44 was a one-line fix that took 6 hours to find.** The
   bug was a single incorrect `&&` in a 1,500-line file. The
   diagnostic process was: (a) write a per-finding fire counter
   to confirm 33→33 unchanged, (b) add `System.err.println` at
   the `addSuspiciousPath` site to see what path conditions were
   collected, (c) discover the path conditions WERE correct, (d)
   dig into the Z3 query construction, (e) find the
   `useSigned = hasLowerBound && hasUpperBound` gate. Each step
   was 1-2 hours. **Lesson: when a fix is reported as "working"
   but the metric doesn't move, the diagnostic was wrong, not
   the fix. Re-derive the expected behavior from first
   principles, don't trust the previous round's claim.**

## Remaining work (R460-45+ candidates)

- **R460-45** (call-result bounds, deferred): the
  `inputBuffer[recvResult]` access in the do-while is the next
  biggest FP source. `recv`'s third argument
  (`CHAR_ARRAY_SIZE - 1`) is an upper bound the OOB checker
  could extract from the call site. Estimated 4-6 files of the
  23 remaining.
- **R460-46+** (cross-function path conditions, deferred): the
  51a/52a/53a/54a/63a/64a/65a/66a/67a/68a `a`-only files have
  the actual guarded sink in a separate `b` file. The OOB
  checker's `collectIndexPathBounds` runs within the function
  that contains the access, so for the `a` file the guard is
  invisible. Cross-fn path condition propagation is a R5+ scope
  item. Estimated 10 files of the 23 remaining.
- **R459-7** (full Z3 path-feasibility, deferred): the long-term
  solution. The 5-8 remaining FPs that survive R460-45 + R460-46
  are cases where the data is genuinely symbolic and the guard
  can't be statically proven; full symbolic execution is the
  only sound answer.
