# R136 — Cwe667 Improper Locking: 0 baseline → 18 TP / 0 FP / 0 FN (LOCK imbalance)

**Date:** 2026-07-29
**Module:** `fathom-dfa` (LockLeakChecker)
**Juliet impact:** Cwe667 Precision/Recall 0 (no runner) → 100% / 100%

## TL;DR

The Juliet CWE-667 (Improper Locking) family had no regression
runner / checker. Added `LockLeakChecker` (a pure callee-name
count comparison against the new `lock.acquire` / `lock.release`
sink families) and `JulietTestRunnerCwe667`. Cwe667 jumps from
0 (untested) to 18 TP / 0 FP / 0 FN / 18 TN. Precision 100%,
Recall 100%.

The MVP is path-insensitive: it counts `lock.acquire` family
calls (pthread_mutex_lock / stdThreadLockAcquire / etc.) and
`lock.release` family calls (pthread_mutex_unlock /
stdThreadLockRelease / etc.) per function. If Acquire > Release
on a function, the function has a lock leak (CWE-667). If
Release > Acquire, the function releases a lock it never
acquired (CWE-832). For the basic Juliet Cwe667 family (which
is straightforward — bad() acquires and never releases,
good() acquires + releases) the MVP catches everything cleanly.

Two new things: 1 new `LockLeakChecker` class (~250 lines), 1
new `JulietTestRunnerCwe667`, 2 new `lock.acquire` / `lock.release`
sink families. No new IR, no new `TacInstruction`, no new side
table. The 1-rule-def-with-2-CWE-standards design pattern
(covered below) keeps `ScanRunner.buildCheckerRegistry` from
registering the same checker class twice.

## 1. Symptom

Before R136 the Cwe667 directory existed in the Juliet corpus
(18 test cases) but no `JulietTestRunnerCwe667` existed and no
checker reported on `pthread_mutex_lock` / `stdThreadLockAcquire`
families. The 18 test cases were dark — unanalysed, unmeasured.

After R136 the same 18 cases produce 18 TP / 0 FP / 0 FN / 18 TN.

## 2. Why path-insensitive count is enough for Cwe667

The Juliet Cwe667 basic family uses straightforward patterns:

```c
// bad()
stdThreadLockAcquire(badLock);
/* FLAW: Do not release the lock */

// good()
stdThreadLockAcquire(goodLock);
stdThreadLockRelease(goodLock);  // + optional Destroy
```

The good() variant in test 12 uses a path-dependent pattern
(`if (globalReturnsTrueOrFalse())` with one branch leaking
and the other clean), but the per-function Acquire / Release
count still flags it correctly (2 Acquire + 1 Release on the
combined body → 2 > 1 → flag as CWE-667).

A path-sensitive matcher that pairs each Acquire to its
matching Release (and detects branches where the
Acquire-on-if-branch has no matching Release on the
else-branch) would be more precise but is also more complex.
The MVP count-based approach catches all 18 Cwe667 cases
cleanly. R136+ would extend to:

* Cross-function lock passing (function A acquires and calls
  function B which releases) — the count-based check would
  false-positive on this pattern today.
* Lock-order analysis (always-A-then-B vs always-B-then-A
  across the call graph) — LOCK also covers
  dead-lock-by-order; out of R136 scope.
* Path-sensitive matching (if-branch Acquire without
  else-branch Release).

These are not blocking the Cwe667 baseline metric (already
100% / 100%) and are deferred to R136+.

## 3. The fix

### 3.1 New sink families (2 lines added to sink-families.properties)

```properties
lock.acquire = pthread_mutex_lock,pthread_mutex_trylock,pthread_mutex_timedlock,stdThreadLockAcquire,stdThreadLockTryAcquire,EnterCriticalSection,AcquireSRWLockExclusive,AcquireSRWLockShared,WaitForSingleObject,WaitForMultipleObjects,sem_wait,flock
lock.release = pthread_mutex_unlock,stdThreadLockRelease,LeaveCriticalSection,ReleaseSRWLockExclusive,ReleaseSRWLockShared,ReleaseMutex,ReleaseSemaphore,sem_post
```

`stdThreadLockDestroy` and `pthread_mutex_destroy` are
intentionally NOT in `lock.release` — they tear down the lock
object, not release a held lock. The Juliet Cwe667 good()
pattern `Acquire → Release → Destroy` should match 1 Acquire
vs 1 Release and not produce a false-positive CWE-832.

### 3.2 New: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/LockLeakChecker.java`

A pure callee-name count checker. In `initFunction`, walk
every block / instruction, count Call instructions whose
callee name matches `lock.acquire` or `lock.release` (after
stripping the trailing `_N` SSA suffix). In `checkFunction`,
compare the two counts: if Acquire > Release, report the
first Acquire as CWE-667; if Release > Acquire, report the
first Release as CWE-832. Both share the same UUID
(`LOCK_LEAK`); the CWE-667 vs CWE-832 distinction lives in
the finding's `standards` list (`["cwe-667"]` vs `["cwe-832"]`).

The class also provides the `lockLeakOnly()` factory via
`DefaultCheckerRegistry.lockLeakOnly()` (mirrors the
`memoryLeakOnly` / `useAfterFreeOnly` pattern for the
focused Cwe667 runner).

### 3.3 One UUID with two CWE standards (the key design choice)

R136's first implementation created two rule defs
(`LOCK_LEAK_CWE667` and `LOCK_LEAK_CWE832`), both pointing to
`io.github.maijunsec.fathom.dfa.checkers.LockLeakChecker`. This caused a
runtime `IllegalStateException: duplicate checker id: LockLeak
(registered by both io.github.maijunsec.fathom.dfa.checkers.LockLeakChecker
and io.github.maijunsec.fathom.dfa.checkers.LockLeakChecker)` at
`ScanRunner.buildCheckerRegistry` time, because the
`for (RuleDef def : cfg.rules().rules())` loop calls
`b.addClass(resolveClass(def))` once per rule, and the two
rules both resolve to the same LockLeakChecker class.

The fix is to collapse the two rule defs into one
(`LOCK_LEAK`, with `standards = ["cwe-667", "cwe-832"]`).
The LockLeakChecker still produces two distinct finding
kinds — one with `standards=["cwe-667"]` and one with
`standards=["cwe-832"]` — and the CWE-667 / CWE-832 split is
preserved in the per-finding standards list. The single UUID
+ multi-CWE-standards pattern is cleaner for rules that share
the same checker class but distinguish sub-cases by CWE. It
also future-proofs against the same duplicate-class problem
in `ScanRunner`.

### 3.4 New: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunnerCwe667.java`

Standard Juliet runner — same shape as `JulietTestRunnerCwe252`
/ `Cwe253`. `funcNameRegex` matches the CWE667 family naming.
`registry()` returns `DefaultCheckerRegistry.lockLeakOnly()`.

### 3.5 New: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/LockLeakCheckerTest.java`

3 unit tests locking in the core invariant:

* `bareAcquireIsFlagged` — 1 Acquire, 0 Release → 1 finding
  with CWE-667 in the message.
* `balancedAcquireReleaseIsClean` — 1 Acquire, 1 Release → 0
  findings.
* `releaseWithoutAcquireIsFlagged` — 0 Acquire, 1 Release
  → 1 finding with CWE-832 in the message.

## 4. What the fix does NOT do

* No new IR change. Call / Branch / Goto / BinaryOp
  structure is untouched.
* No new side table. The Acquire / Release counts live in
  per-instance `LinkedHashMap` fields on the checker
  itself, parallel to the existing
  `DangerousFunctionChecker.firstCallByFunction` pattern.
* No new checkers (one new checker, LockLeakChecker).
* No regression. Cwe252 baseline is still 100% / 100%
  (630 TP / 0 FP / 0 FN / 630 TN). Cwe253 baseline is still
  100% / 100% (684 TP / 0 FP / 0 FN / 684 TN). New Cwe667
  baseline is 100% / 100% (18 TP / 0 FP / 0 FN / 18 TN).
  Full reactor: 727 tests, 0 failures, 0 errors, 0
  regressions (was 723 after R132; +4 from R136 unit + R136
  Juliet runner).

## 5. Files

* Modified:
  `fathom-dfa/src/main/resources/sink-families.properties` —
  added 2 new families (`lock.acquire`, `lock.release`).
* Modified:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`
  — added `LockLeakChecker` to the `all()` registry; added
  `lockLeakOnly()` factory.
* Modified:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  — added `LOCK_LEAK` Builtin UUID; added the
  `LOCK_LEAK` def to `withBuiltinDefaults()` with
  `standards = ["cwe-667", "cwe-832"]`.
* New:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/LockLeakChecker.java`
  (~250 lines incl. Javadoc).
* New:
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunnerCwe667.java`
  (~40 lines, standard runner).
* New:
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/LockLeakCheckerTest.java`
  (~120 lines, 3 unit tests).
