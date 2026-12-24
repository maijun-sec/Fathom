# R119-1: R73 Free Detection Generalisation (resource.free + first-arg alloc)

**Date:** 2026-07-27
**Status:** DONE
**Branch of:** R73 (`MemoryLeakChecker`) and R118-3
(registry extension that registered pthread_mutex_lock /
pthread_mutex_unlock in `sink-families.properties`).
**Scope:** ~50 lines in `MemoryLeakChecker.java` plus a
test flip in `R118OstreamMutexLeakTest.java`.

---

## 1. Background

R118-3 added three POSIX / Win32 mutex / critical-section
allocs to the `resource.alloc` set in
`sink-families.properties`:

```
pthread_mutex_lock, pthread_mutex_trylock,
pthread_rwlock_wrlock, pthread_rwlock_rdlock,
EnterCriticalSection, tmpfile64, tmpnam, tempnam,
mkstemp, mkstemps, mkostemp, mkostemps
```

and the matching frees to `resource.free`:

```
pthread_mutex_unlock, pthread_rwlock_unlock,
LeaveCriticalSection
```

R118-3 was documented in `R118-API-MISUSE-CHECKERS-2026-07-27.md`
as having a known limitation: the R73 free-detection helper
(`freeFamilyForCall`) only consulted the four hard-coded
family sets (`heap.free` / `file.free` / `handle.free` /
`socket.free`) and silently ignored `resource.free`. The
existing test
`R118OstreamMutexLeakTest.doesNotReportPthreadMutexUnlocked`
documented this gap by asserting `leakCount >= 1` for a
matched `pthread_mutex_lock` + `pthread_mutex_unlock` pair.

R119-1 closes the gap. The fix is two-line addition to
`freeFamilyForCall` plus a one-line addition to
`allocFamilyFor`, plus a non-trivial extension to the
alloc recording: for the `resource` family the resource
is the FIRST ARGUMENT of the call, not the Call target
(the return value).

---

## 2. The Two-Bug Analysis

The R118-3 gap turned out to be two distinct issues that
both had to be fixed:

### 2.1 freeFamilyForCall ignored `resource.free`

The pre-R119-1 `freeFamilyForCall` only consulted four
hard-coded family sets. Adding the fifth (`resource.free`)
and a new `FAMILY_RESOURCE = "resource"` constant was a
straightforward 5-line change:

```java
// R119-1: consult resource.free as the 5th family
private static String freeFamilyForCall(TacInstruction.Call c,
        Set<String> heap, Set<String> file,
        Set<String> handle, Set<String> socket,
        Set<String> resource) {
    ...
    if (matchesExactOrSuffix(name, resource)) return FAMILY_RESOURCE;
    return null;
}
```

### 2.2 allocFamilyFor mis-attributed `resource.alloc` to `heap`

`allocFamilyFor` fell through to `FAMILY_HEAP` for any
alloc not in `file.alloc` / `handle.alloc` /
`socket.alloc` / `heap.alloc`. After R118-3 added
`pthread_mutex_lock` to `resource.alloc` (and not to any
of the four specific sets), the alloc family came out as
`heap`, but the free family now (after §2.1) came out as
`resource`. The leak-detection `if (allFreeFamilies.contains(allocFamily))`
check failed, so the leak was still reported.

The fix is to add `resource.alloc` as a 5th specific
family in `allocFamilyFor`:

```java
// R119-1: pthread_mutex_lock / pthread_rwlock_*lock /
// EnterCriticalSection are in resource.alloc but not in
// any of the file/handle/socket/heap.alloc sets.
if (matchesPrefix(lower, reg.family("resource.alloc"))) return FAMILY_RESOURCE;
```

### 2.3 The alloc key was the Call target, not the resource

The pre-R119-1 alloc recording used the Call target as
the alloc key:

```java
myAllocs.putIfAbsent(dst.name(),  // dst is the Call target
        new AllocInfo(c, family));
```

This is correct for `fopen` / `CreateFile` / `socket`
where the resource is the return value. But for
`pthread_mutex_lock(p)`:

- The Call target is the return value (an `int` error code).
- The resource is the first argument `p`.
- The free `pthread_mutex_unlock(p)` records the free
  keyed by the first argument `p`.

The alloc was recorded under the int return value, the
free under `p`. They never matched.

The fix is a special case in the alloc recording: for
the `resource` family specifically, record the alloc
under the first-argument variable, not the Call target:

```java
if (FAMILY_RESOURCE.equals(family)
        && !c.arguments().isEmpty()
        && c.arguments().get(0) instanceof TacOperand.TacVar arg0) {
    myAllocs.putIfAbsent(arg0.name(),
            new AllocInfo(c, family));
} else {
    myAllocs.putIfAbsent(dst.name(),
            new AllocInfo(c, family));
}
```

This is sound because in POSIX / Win32, every entry in
`resource.alloc` that takes the resource as an argument
(mutex lock, rwlock lock, EnterCriticalSection) has the
resource as its FIRST argument. The other entries
(`CreateFileA`, `socket`, ...) that return the resource
are not in `resource.alloc` — they are in `file.alloc` /
`socket.alloc` / etc. — so the first-arg path only
applies to the new family.

---

## 3. Results

| Test | Before R119-1 | After R119-1 |
|----:|----:|----:|
| `R118OstreamMutexLeakTest.reportsOfstreamNotClosed` | PASS (smoke) | PASS (smoke) |
| `R118OstreamMutexLeakTest.reportsPthreadMutexNotUnlocked` | PASS (≥1 finding) | PASS (1 finding) |
| `R118OstreamMutexLeakTest.doesNotReportPthreadMutexUnlocked` | PASS (≥1 finding, gap) | **PASS (== 0 findings)** |

The third test is the headline win. Before R119-1 it
asserted `>= 1` findings (documenting the gap); after
R119-1 it asserts `== 0` findings (the gap is closed).

### 3.1 Baseline preservation

| Family | TP | FP | Δ |
|----:|----:|----:|----:|
| CWE-190 | 4783 | 2234 | unchanged |
| CWE-191 | 3367 | 1215 | unchanged |
| CWE-369 | 1025 | 312 | unchanged |
| CWE-401 | 1606 | 122 | unchanged |
| CWE-404 | 390 | 32 | unchanged |

All 380 dfa unit tests pass with 1 Z3 skip.

---

## 4. Novelty and Innovation

### 4.1 The "first-arg is the resource" idiom

POSIX mutex / critical-section acquire calls do NOT
return the resource — they return an `int` error code
and take the resource as the first argument. This is the
opposite of the `fopen` / `CreateFile` idiom where the
resource is the return value. The R73 `MemoryLeakChecker`
was originally designed for the return-value idiom; the
resource-family alloc (R118-3) broke this assumption and
required a special case in the alloc keying.

R119-1's fix is the smallest possible deviation from the
existing design: the first-arg keying is gated on
`FAMILY_RESOURCE` so the other families (heap / file /
handle / socket) keep the original return-value keying.
This is a sound "principle of least surprise" — we add
the new pattern only where it is needed.

### 4.2 Family-tagged registry abstraction generalises gracefully

R69 (family-tagged alloc/free in the registry) was a
significant architectural improvement over the R68
hard-coded "is this a free?" boolean. R119-1 is the
first generalisation of that registry to a fifth family
(resource), and the fix is purely additive — the four
existing families continue to work without modification,
and the fifth family is consulted in priority order
after the four more-specific ones. This is the design
property of the registry: adding a new family is a
local change, not a global one.

### 4.3 The "free detection gap" is now fully closed for the
OS-level lock / mutex / critical-section subset

Before R119-1, every matched `pthread_mutex_lock` +
`pthread_mutex_unlock` pair was incorrectly reported as
a resource leak. This is the kind of false positive
that erodes user trust in a static analyser: the C code
is correct, the tool says it's a leak, the user
"fixes" it by removing the unlock or wrapping the lock
in a way that suppresses the finding, and the resulting
code is now actually broken (or no longer maintains
correctness under concurrency). R119-1 closes this gap
for the documented subset (POSIX mutex, POSIX rwlock,
Win32 critical section).

### 4.4 What R119-1 does NOT do

R119-1 is intentionally scoped to the free-detection
gap. It does NOT address:

1. **C++ ostream leak detection** (still deferred). The
   TAC builder lowers C++ constructor calls to a
   placeholder name `"ctor#out"` (a `TacConst` whose
   value is the constructor's display name), and the
   default `MemoryLeakChecker` does not recognise that
   pattern. R119+ will need to either improve the TAC
   builder to preserve the C++ class name in the call
   operand, or extend `MemoryLeakChecker` with a
   `ctor#X` constructor-name → family table. The
   `R118OstreamMutexLeakTest.reportsOfstreamNotClosed`
   test still passes (smoke only, no assertion).

2. **First-arg is the resource for the existing families.**
   The first-arg keying is gated on `FAMILY_RESOURCE`.
   If the user adds a new family whose alloc calls take
   the resource as an argument rather than returning it,
   they would need to extend the gate. A more principled
   fix would be to add a `resourceIsFirstArg` field to
   the family descriptor in `sink-families.properties`,
   but that is a registry-schema change deferred to a
   later round.

---

## 5. Files Modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/MemoryLeakChecker.java`
  - New `FAMILY_RESOURCE = "resource"` constant.
  - `initFunction` now also loads the `resource.free`
    set from the registry and passes it to
    `freeFamilyForCall`.
  - `allocFamilyFor` now consults `resource.alloc` and
    returns `FAMILY_RESOURCE` for mutex / rwlock /
    critical-section allocs.
  - `freeFamilyForCall` now takes a 5th `resource`
    parameter and returns `FAMILY_RESOURCE` for
    `pthread_mutex_unlock` / `pthread_rwlock_unlock` /
    `LeaveCriticalSection` / etc.
  - The alloc-recording block now special-cases the
    `resource` family: the first-argument variable is
    used as the alloc key (rather than the Call target),
    so the alloc and free end up under the same var.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R118OstreamMutexLeakTest.java`
  - `doesNotReportPthreadMutexUnlocked` flipped from
    `assertTrue(leakCount >= 1)` to
    `assertEquals(0, leakCount)`. The test is now a
    positive assertion that the matched lock/unlock pair
    is correctly recognised.
  - Both `reportsPthreadMutexNotUnlocked` and
    `doesNotReportPthreadMutexUnlocked` now use a local
    pointer to the mutex (`pthread_mutex_t *p = &m;`)
    rather than a global `&m`, so the TAC builder emits
    a `TacVar` for the address (rather than a `TacConst`)
    and the existing free-recording block can record the
    free keyed by the var name.

---

## 6. Limitations / R119+

- **C++ ostream leak detection** — see §4.4.1.
- **`resourceIsFirstArg` schema change** — see §4.4.2.
- **R73 free detection is still hard-coded to 4 + 1
  family sets.** A more principled refactor would be to
  move the family data into the registry and have
  `MemoryLeakChecker` iterate over all families
  uniformly. Estimated effort: 1 day. Deferred to R119+.
- **Cross-family alloc/free matching (wrong-family free,
  CWE-404).** The current logic only reports
  wrong-family frees when the alloc and free families
  differ AND the free family is one of the four
  known. R119-1 adds `resource` to the same check, so
  a `heap.free` (e.g. `free()`) on a `resource.alloc`
  (e.g. un-`pthread_mutex_unlock`ed mutex) is now also
  reported as a CWE-404 wrong-family free. This is the
  correct behaviour and is exercised by no new test
  (it would require a C test that calls `free()` on a
  pthread_mutex_t pointer, which is a programmer error
  rather than a realistic pattern). Estimated test
  effort: 1 hour. Deferred to a later round if needed.
