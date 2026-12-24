# Round 13 — CWE-590 free_* stack-allocated via ALLOCA macro

## Background

Baseline (R11) CWE-590 per-category (free_* family):
- free_int64_t_, free_struct_, free_char_, free_int_, free_wchar_t_,
  free_long_: each 40/153 (113 FN each, total 678 FN)

The bad pattern:
```c
int64_t dataBuffer[100];   // stack-allocated (or alloca() etc.)
data = dataBuffer;
free(data);                // FLAW: free stack memory
```

`free_*_alloca_*` variants use the C `alloca()` macro. C/C++ IR
builder preserves the macro's original case (`ALLOCA`, `alloca`,
`__builtin_alloca`) — it does NOT normalise the case. The previous
matcher was case-sensitive and only matched the exact string
`"alloca"` or `"__builtin_alloca"` plus a `_NN` suffix, so:
- `ALLOCA_0(binop_0)` (uppercase form) — never matched
- The C++ test wrapper (which uses `ALLOCA` macro from the Juliet
  stub) — never matched either

Result: stack allocations were mis-classified as STATIC (default
fallback), and `free()` on a STATIC-typed value was never flagged.

## Change

`FreeNonHeapChecker.java`:

1. Lower-case the callee name (and strip a leading underscore) before
   matching against the `alloca` / `__builtin_alloca` / `operator
   new` / `operator new[]` family. This is a localised case-folding
   fix — same family we already supported, just case-insensitive so
   the `ALLOCA` form produced by C/C++ macro preservation is
   recognised.
2. Strip a trailing numeric suffix (`_0`, `_1`, ...) so `ALLOCA_0`
   matches `alloca` even when the IR builder adds the disambiguator
   suffix.

Also: register `TacInstruction.Alloc` (uppercase-A, C++ `new T`) so
that C++ test cases that go through the `Alloc` IR form get a
proper `NEW` / `NEW_ARRAY` annotation. This second piece doesn't
fire on the Juliet corpus (C++ `new` is still lowered to a Call
into `operator new` in the current test inputs), but it's the right
shape for forward compat with future IR builder changes.

## Result

CWE-590 240 → 360 TP (+120, +50%):

| sub-category        | R11  | R13  | ΔTP  |
|---------------------|------|------|------|
| free_int64_t_       |  40  |  60  | +20  |
| free_struct_        |  40  |  60  | +20  |
| free_char_          |  40  |  60  | +20  |
| free_int_           |  40  |  60  | +20  |
| free_wchar_t_       |  40  |  60  | +20  |
| free_long_          |  40  |  60  | +20  |

CWE-590 Recall 24.8% → 37.2% (+12.4pp). 0 new FP. The
`delete_*_alloca_*` categories (C++ `delete` on alloca result)
still miss because of the 68/81 family-split pattern (the `delete`
sink lives in a different translation unit than the `alloca`
source), but the simple single-file `free_*_alloca_*` cases are
now properly caught.

## Files touched

- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java`
  - Case-insensitive matching for `alloca` / `__builtin_alloca`
  - Numeric-suffix stripping (`alloca_0` → matches `alloca`)
  - `TacInstruction.Alloc` registered (NEW / NEW_ARRAY)

No hardcoded Juliet patterns. The fix is a general
case-folding rule for macro-preserved callee names.
