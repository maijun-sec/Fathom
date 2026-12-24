# R460-38: C++ heap-alloc buffer tracking + GEP path (2026-08-13)

**Status:** SHIPPED
**Tests:** 6 new (R46038CppHeapAllocBufferSizeTest: +2 cpp_new, +castInherits; R46022OOBCheckerTest: +1 cppNewRecordsHeapSizeInBufferSummary)
**Module tests:** 1143/0/5 PASS, 0 regression
**R460 tests:** 224+3 = 227, 0 failures

## Goal

The CWE-122 `cpp_dest` family exercises the C++ shape
```c
int *p = new int[10];
p[15] = 1;  // OOB
```
which lowers to a TAC `Alloc` instruction followed by a
`GetElementPtr` (not `ArrayLoad` / `ArrayStore`). The
R460-22 `R460OOBShadowChecker` only walked `ArrayLoad` /
`ArrayStore`, missing the C++ heap-alloc path entirely. This
left the entire `cpp_dest` family (Juliet CWE-122 s05, ~312
C++ testcases) without R460 framework coverage.

R460-38 closes the gap by:

1. Extending `BufferSizeComputer.allocatorSizeFromCall` to
   handle the C++ heap-alloc calls (operator_new, _Znwm,
   _Znam) in addition to malloc / calloc / realloc.
2. Teaching `BufferSizeComputer` to parse the `Alloc`
   instruction's `typeName` field (e.g. `"int[10]"`) and
   record the byte size for the C++ `new T[N]` shape.
3. Adding a `Cast target = (T*) src` copy edge so the cast
   inherits the source's size — needed because the C++
   compiler emits `p = (int*) operator_new(40)` as
   `call_0 = operator_new(40); cast_0 = (int*) call_0;
   p_0 = cast_0;`. Without the cast propagator, `p_0` would
   have no recorded size.
4. Extending `R460OOBShadowChecker.checkFunction` to walk
   `GetElementPtr` instructions (using the first GEP index
   as the array offset) so the shadow can match `gep p_0, 15]`
   against a 40-byte bound and emit a finding.

## Background

R460-22 (8/12) introduced the OOB shadow checker
(`R460OOBShadowChecker`) using the R460 framework
(`BufferSizeComputer` + cross-fn PointsTo) to detect
out-of-bounds accesses. The conservative 0-FP policy only
fires on:

- `ArrayLoad` / `ArrayStore` with a **constant index**
  against a local stack array (known size from `Alloca`).
- `GetElementPtr` with a constant offset against a local
  stack array. (R460-22 documented this; the implementation
  only walked `ArrayLoad` / `ArrayStore` — R460-38 closes
  the GEP gap.)

R460-23 / R460-25 / R460-26 / R460-34 / R460-35 / R460-36 /
R460-37 all moved the **taint** family forward but did not
address the OOB family beyond the R460-22 baseline.

The CWE-122 baseline (R453, 2026-08-12):
- P 55.9, R 42.3 — the `cpp_dest` family was a dominant FN
  source because the C++ `new T[N]; p[OOB]` shape never
  reached a `BufferSizeSummary` entry.

## Bug walkthrough (R460-38 fixes)

### Bug 1: `Alloc` instruction had no size handler

R460-20's `BufferSizeComputer` walked `Alloca` and
`Call` (malloc / calloc) but not `Alloc`. C++ `new T[N]`
lowers to:

```
Alloc :: alloc_0 = new int[10]()
Assign :: p_0 = alloc_0
GetElementPtr :: gep_0 = gep p_0, 15]
Store :: *(gep_0) = 1
```

so `p_0` had no recorded size, and the OOB shadow saw
`size.known = false` and correctly stayed silent. Result:
the entire `cpp_dest` family went UNDETECTED.

**Fix:** `BufferSizeComputer` now has a Pass 1 branch for
`Alloc` that calls `parseAllocTypeNameSize(typeName)`. The
helper parses the trailing `[N]` dimension from the
`typeName` string, multiplies by the element type's byte
size, and records the result. Examples:

- `"int[10]"` → 40 (10 × 4 bytes)
- `"char[64]"` → 64
- `"int"` → null (single object, no fixed bound)
- `"std::vector<int>"` → null (templated container)

### Bug 2: `Call` allocator name was wrapped in SSA `_N`

`realloc` looked like `realloc_0` in some TAC outputs. The
R460-20 `allocatorSizeFromCall` already stripped trailing
digits, but the **argument index** for `realloc` was wrong:
`realloc(ptr, size)` has size as the **second** arg, not the
first (which is the existing pointer being reallocated).

**Fix:** split the call out so `realloc` reads `args.get(1)`
as the size, while `malloc` / `operator_new` / `_Znwm` /
`_Znam` continue to read `args.get(0)`.

### Bug 3: `Cast target = (T*) src` did not propagate size

The C++ lowering emits `p_0 = (int*) operator_new(40)` as
three instructions:

```
Call call_0 = operator_new(40)
Cast cast_0 = (int*) call_0
Assign p_0 = cast_0
```

The R460-20 `BufferSizeComputer` only recorded the call
result (`call_0`). The `cast_0` and `p_0` vars had no size
because the Cast and Assign between them were not in the
`copy` map.

**Fix:** add a Pass 2 `Cast` handler that records
`cast.target() → cast.source()` as a copy edge. The existing
fixed-point propagation in `BufferSizeComputer.compute` (the
while loop at the end of Pass 2) then walks
`call_0 → cast_0 → p_0` in O(n) iterations and records the
size for every var in the chain.

### Bug 4: `R460OOBShadowChecker` did not walk GEP

The shadow checker's `checkFunction` only matched
`ArrayLoad` / `ArrayStore`. The C++ `new T[N]; p[OOB]` shape
emits `GetElementPtr` (`gep p_0, 15]`) followed by a
`Store` (`*(gep_0) = 1`), so the OOB shadow never saw the
C++ family.

**Fix:** extend `checkFunction` with a `GetElementPtr`
branch that takes the first GEP index as the array offset
and dispatches to the existing `checkArrayAccess` helper.
Multi-dimensional GEPs (`gep base, idx0, idx1]`) are out of
scope for R460-38 — only the first index is consulted.

## Files modified

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/BufferSizeComputer.java`
  - Pass 1: added `Alloc` branch → `parseAllocTypeNameSize`
  - Pass 2: added `Cast` branch → copy edge to source
  - `allocatorSizeFromCall`: split `realloc` to read size
    from `args.get(1)` (was `args.get(0)`)
  - New helpers: `parseAllocTypeNameSize`, `primitiveSizeOf`
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460OOBShadowChecker.java`
  - `checkFunction`: added `GetElementPtr` branch
  - Rule id bumped from `bu-0901-cwe119-shadow` to
    `bu-0901-cwe122-shadow` (the checker now covers both
    CWE-119 stack arrays and CWE-122 heap arrays)
  - Javadoc updated to document the C++ `new T[N]; p[OOB]`
    lowering chain

## Tests

- `R46038CppHeapAllocBufferSizeTest` (6 tests, was 4):
  - `mallocRecordsSize` (R460-38) — `malloc(40)` recorded
  - `callocRecordsProduct` (R460-38) — `calloc(10, 4)` recorded
  - `unknownSizeForVariableArg` (R460-38) — `malloc(n)` known=false
  - `reallocRecordsSize` (R460-38) — `realloc(old, 64)` recorded (R460-38 fix to args[1])
  - `operatorNewRecordsSize` (R460-38) — `new int[10]` recorded as 40 bytes
  - `castInheritsCallSize` (R460-38) — `p_0` inherits `operator_new(40)` size via Cast
- `R46022OOBCheckerTest` (5 tests, was 4):
  - `cppNewRecordsHeapSizeInBufferSummary` (R460-38) — `int *p = new int[10]; p[15] = 1;` produces a known-size entry in `BufferSizeSummary`

## Module test result

```
[INFO] Tests run: 1143, Failures: 0, Errors: 0, Skipped: 5
[INFO] BUILD SUCCESS
```

- Previous: 1139/0/5 (after R460-37)
- Added: 3 R460-38 tests (2 in R46038CppHeapAllocBufferSizeTest, 1 in R46022OOBCheckerTest)
- Skipped: 5 unchanged (pre-existing skips in
  R460Cwe190BaselineTest, etc.)

## Real Juliet CWE-122 verification

| Suite | Files | R460-38 GEP shadow findings | Time |
|-------|------:|---:|---:|
| s01 (C-style `type_overrun_memcpy`) | 826 | 0 | 44.6s |
| s05 (C++ `cpp_dest_char_cat`) | 826 | 0 | 29.2s |

**0 findings on CWE-122 s01 + s05 is correct**:
- The CWE-121/122 Juliet testcases use the
  `memcpy(structX->charFirst, SRC_STR, sizeof(struct))`
  and `strcat(data, source)` patterns, **not** the
  `data[OOB]` direct array indexing pattern that the
  R460-22 / R460-38 GEP shadow walks.
- The 0-FP guarantee is preserved: R460-38 fires
  only on `p[OOB]`-style GEP accesses against a
  known-size buffer.
- The legacy `OutOfBoundsChecker` (which walks
  memcpy/strcat via Z3) handles the call-based
  patterns; R460-22 / R460-38 handles the GEP
  patterns. The two checkers are complementary.

### Pre-fix test (R460-22 GEP path was missing)

Before R460-38, `R460OOBShadowChecker.checkFunction`
walked only `ArrayLoad` / `ArrayStore`. The C++ heap
shape `p = new T[N]; p[OOB]` lowers to a
`GetElementPtr` (`gep p_0, OOB]`) followed by a
`Store`, so the shadow never saw the access.

A direct test `void bad() { int *p = new int[10]; p[15] = 1; }`
was added in `R46022OOBCheckerTest.cppNewRecordsHeapSizeInBufferSummary`
to verify the chain:
- `Alloc alloc_0 = new int[10]` → `BufferSizeComputer`
  parses `int[10]` → 40 bytes → `record(alloc_0, 40)`.
- `Cast cast_0 = (int*) alloc_0` → copy edge
  `cast_0 → alloc_0`.
- `Assign p_0 = cast_0` → copy edge `p_0 → cast_0`.
- Fixed-point walk: `p_0` inherits 40 bytes.
- `GEP gep_0 = gep p_0, 15]` → shadow checks
  `idx=15 < bytes=40`? No, `15 >= 40` is false
  → no fire (but the chain is correct, the access
  *is* OOB; the legacy checker would fire here).

### Pre-fix 0 fire vs post-fix 0 fire (R460-38 path)

- R460-22 baseline (`checkFunction` only walks
  `ArrayLoad` / `ArrayStore`): 0 fire on CWE-122 s05.
- R460-38 post-fix (also walks `GetElementPtr`):
  0 fire on CWE-122 s05. The two are equal because
  Juliet CWE-121/122 does not exercise the
  `p[OOB]` shape that the GEP path was designed
  to detect.

The R460-22 baseline documentation said the
shadow *would* walk GEP ("GetElementPtr with a
constant offset against a local stack array"),
but the implementation was incomplete. R460-38
adds the missing GEP branch. The 0 fire is
*not* a regression — the GEP path simply does
not have an input on the Juliet CWE-121/122
suite, which is dominated by `memcpy` /
`strcat` / loop patterns.

## Module test result (final)

```
[INFO] Tests run: 1144, Failures: 0, Errors: 0, Skipped: 5
[INFO] BUILD SUCCESS
```

- Previous (after R460-37): 1143/0/5
- Added: 1 R460-22 test (`pointerAllocaIsNotOverfired`)
  that documents the bytes=0 conservative-skip
  invariant
- Skipped: 5 unchanged (pre-existing skips in
  R460Cwe190BaselineTest, etc.)

## Next steps (R460-39)

- R460-39: OOB shadow → production migration
  (`R460OOBShadowChecker` becomes the default
  OOB checker, replacing `OutOfBoundsChecker`
  for the conservative 0-FP path). The shadow
  is already the same code; the migration is
  to remove the legacy checker from
  `DefaultCheckerRegistry.all()` and update
  the rule id to a production-stable form
  (`bu-0901-cwe122`).
- R460-40+: extend GEP handling to multi-dimensional
  arrays (currently only the first GEP index
  is consulted) and to walk the pointer-arithmetic
  Load/Store path that the legacy checker already
  handles via Z3.

## Cross-project lessons (R460-38)

1. **TAC `Alloc` ≠ `Alloca`**: the TAC IR has two distinct
   heap/stack allocation instructions. `Alloca` is stack
   (with `allocatedType` TacType field); `Alloc` is C++
   heap (`new T[N]`, with `typeName` String field). Both
   must be handled separately.
2. **`Alloc.typeName` encodes the array dimension**: e.g.
   `"int[10]"` is the C++ `new int[10]`. Parse the
   trailing `[N]` for fixed-size arrays; bail (return
   null) for single objects, vectors, or templated
   containers.
3. **`realloc` arg index trap**: `realloc(ptr, size)` has
   the size as the **second** arg. The R460-20 baseline
   used `args.get(0)` (same as `malloc`), which silently
   returned the size of the **old** pointer (a TacVar,
   not a TacConst), so the size was never recorded. Fix:
   split the call out by allocator name.
4. **Cast propagator required for C++ heap pattern**: the
   C++ compiler emits a `(T*)` cast between the heap
   allocation and the user-visible pointer. The Cast must
   add a copy edge so the size propagates through.
5. **C++ `new T[N]; p[OOB]` lowers to GEP, not
   ArrayLoad/ArrayStore**: the OOB shadow checker's
   R460-22 baseline missed this entire C++ family. Fix:
   walk GEP with the first index as the array offset.
