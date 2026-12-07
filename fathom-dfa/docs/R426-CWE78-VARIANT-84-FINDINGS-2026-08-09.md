# R426 (2026-08-09) — CWE-78 _84 (C++ class ctor/dtor) — 0 Δ (multi-round)

## Background

The CWE-78 _84 Juliet family uses a C++ class with
a constructor and destructor. The data flow:
- `bad()` creates a new object, passing `data` to ctor
- The ctor stores `data` in a field, calls recv() to
  overwrite it
- `bad()` deletes the object
- The dtor uses the field in the sink

## Investigation

Created `R426Cwe78Variant84DiagnosticTest` to
iterate the _84 family (s01 only, 8 representative
variants).

### Result: 0/8 fire

The R246 implicit-this field chain fix doesn't cover
this. The C++ class ctor/dtor pattern is too different
from the simple field access R246 handles.

## Why 0 Δ

The _84 family requires:
1. C++ class field tracking (R246 covers
   implicit-this but not explicit ctor/dtor)
2. C++ constructor call tracking (passing data to ctor)
3. C++ destructor call tracking (using data in dtor)

The constructor and destructor are separate functions
(`CWE78_..._84_bad::CWE78_..._84_bad` and `::~bad`).
The data flow is:
- ctor param `dataCopy` → ctor field `data`
- ctor field `data` (after recv overwrite) → dtor
  field `data` (same memory, no explicit flow)
- dtor field `data` → sink

Without proper C++ class support, the engine can't
follow the data through the ctor/dtor boundary.

## Suggested fix (deferred to R428+)

A C++ class field chain fix similar to R246 but for
explicit ctor/dtor. The mechanism:
- When calling a ctor, seed the calleeEntry's
  fieldMap with the caller's local args (by value)
- When the ctor Assigns to a class field (this->field),
  propagate to the caller's fieldMap
- When calling a dtor, the fieldMap is implicit (same
  object) so the dtor reads from the seeded map

This is a multi-round fix requiring:
- Detection of ctor/dtor functions (by name or by
  signature)
- Field tracking across ctor → caller → dtor
- Update to TaintAnalysis.traceIntoCallee

Out of scope for a single round.

## Cumulative state

CWE-78 R417 → R426:
- TP: 4170 → 4170 (0 Δ)
- 0 regression

## Artifacts

- `R426Cwe78Variant84DiagnosticTest.java` — s01 _84
  iteration, 2.6s, 0/8 fire
- Confirmed: R246 doesn't cover C++ ctor/dtor pattern
