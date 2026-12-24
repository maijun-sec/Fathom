# R46 — sizeof(char) returning size_t size (4) instead of 1

Date: 2026-07-19

## Symptom

`100*sizeof(char)` in C source lowered to `100*4 = 400`
in the IR. The expected value is `100*1 = 100`. This
shows up in every Juliet CWE-121/122/124/126/127
test case that uses `100*sizeof(char)` in an
`ALLOCA` / `malloc` / `memcpy` size argument, e.g.:

```c
char * dataBuffer = (char *)ALLOCA(100*sizeof(char));
```

The `BufferSizeSummary` Alloca fold then records the
buffer size as 400 bytes (the lowered size), not 100.
Downstream the OOB checker's bound-vs-size arithmetic
breaks:

- GOOD case `data = dataBuffer; data[100-1] = '\0'`:
  bound = 400, idx = 99, 99 < 400 → no fire. But the
  R45 fold hits 99 < 100, the right answer.
- BAD case `data = dataBuffer - 8; data[100-1] = '\0'`:
  bound = 400 (the wrong 400-byte alloca size
  propagates through the offset), idx = 99, 99 < 400 →
  no fire. The checkPointerArithmetic on the Store
  via `data = dataBuffer - 8` still catches the
  underwrite via the negative-offset check, but
  the bound for the main GEP path is now wrong,
  leading to many spurious OOB reports on the
  char_alloca_memcpy family.

## Fix

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`

The pre-existing `tryEvaluateTypeIdSizeof` had three
paths (declared-type registry, TypeMapper via
`getExpressionType()`, IASTSimpleDeclSpecifier
fallback). The second path was wrong: it used
`tid.getExpressionType()` which returns the type
of the sizeof expression itself (size_t on most
platforms, 4 bytes), not the operand's type.

R46 replaces path B with a direct read of the
`IASTDeclSpecifier` behind the `IASTTypeId`. For
primitives the size is read from
`IASTSimpleDeclSpecifier.getType()` via the
same kind-to-size map that path C used. For
pointer abstract declarators (`sizeof(T*)`) the
size is the platform pointer width (4 on 32-bit,
default).

## Expected impact

- `100*sizeof(char)` now correctly lowers to 100.
  The BufferSizeSummary Alloca fold records 100,
  and the OOB checker's bound arithmetic aligns
  with the source-level buffer size.
- Cwe121/122/124/126/127 should see a measurable
  FP reduction on the `*_alloca_memcpy` /
  `*_declare_memcpy` / `*_malloc_memcpy` families
  where the `size == bound` self-equality fire was
  a real concern.

## Status (preliminary)

Background Juliet run is in progress.
