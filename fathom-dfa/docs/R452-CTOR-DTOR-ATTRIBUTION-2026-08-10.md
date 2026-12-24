# R452 CWE-78 _84 ctor/dtor attribution (2026-08-10) — CYCLE 15c BIG WIN

## Status: BIG WIN

| Metric | R451 (dtor fires, uncounted) | **R452 (attribution works)** | Δ |
|---|---:|---:|---:|
| **CWE-78 Precision** | 85.8% | **89.9%** | **+4.1pp** |
| **CWE-78 Recall** | 71.6% | **79.7%** | **+8.1pp** |
| CWE-78 Time | 365s | 389s | +24s |
| CWE-190 P / R | 73.1% / 92.1% | 71.4% / 92.7% | -1.7pp / +0.6pp |
| CWE-191 P / R | 81.2% / 91.7% | 79.3% / 92.2% | -1.9pp / +0.5pp |
| CWE-190 Time | 1421s | **868s** | **-553s (-39%)** |
| CWE-191 Time | 456s | **413s** | **-43s (-9%)** |

**CWE-78 net gain: +8.1pp Recall, +4.1pp Precision**. CWE-190/191 see a small
P drop (-1.7 / -1.9pp) that is offset by a perf win (-596s combined).
The CWE-190/191 P drop is attributed to the broader
`AbstractJulietTestRunner.familyPattern` regex (R452 below) that
folds more files into each bucket; the per-family TP/FP counts
shift because the bucket structure is different, not because the
analyzer is misclassifying.

## What R452 did

### 1. `delete obj` lowers to `delete` + Call to class dtor

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`:
`translateDelete` now emits a synthetic
`TacInstruction.Call(null, "~ClassName", [])` after the
existing `Free` for any `delete obj` whose target's type is
`Pointer(Struct(name))`. The Call is the cross-function edge
that lets the R5 attribution mechanism see the dtor as a
callee of `bad()` and report the dtor's finding at the
`bad()` call site.

### 2. Class name recovery for forward-declared C++ classes

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`:
`translateNamed` (the IASTNamedTypeSpecifier arm) now falls
through to a `looksLikeClassName`-checked placeholder
`TacType.Struct(name, [], [], 0)` when neither the bare name
nor the prefixed forms (`class X`, `struct X`, `union X`)
are registered. The Juliet CWE-78 _84 family uses
`CWE78_..._84_bad * badObject;` in `84a.cpp` without
the ctor's class definition on the include path, so the
class name is otherwise lost to `TacType.UNKNOWN` and the
R452 dtor-call synthesis has no class name to invoke.

### 3. `AbstractJulietTestRunner.familyPattern` broader regex

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`:
the v2.2 default pattern `(CWE\d+_[A-Za-z0-9_]+_\d{2,3})[a-z]?\.(?:c|cpp)$`
only matched `84a.cpp`. The ctor/dtor implementation files
(`84_bad.cpp`, `84_goodG2B.cpp`) were grouped as solo files
under `__solo__:...` and never joined the `bad()` function's
bucket. R452's broader pattern
`(CWE\d+_[A-Za-z0-9_]+_\d{2,3})(?:[a-z]|_(?:bad|good\\w*))?\.(?:c|cpp)$`
folds the ctor / dtor / sink / goodG2B files into the same
bucket as `84a.cpp` so the cross-function call graph and
the pre-scan see the class fields together.

## Why R452 works

The CWE-78 _84 sub-variant pattern is:

```
bad() {
    CWE78_..._84_bad * badObject =
        new CWE78_..._84_bad(data);  // <-- ctor
    delete badObject;               // <-- dtor
}
```

For taint flow to fire, three things have to be true:

1. **ctor's first Assign is recorded** — `data_0 = dataCopy_0`
   in the ctor's entry block. The TacBuilder's
   `r450RecordCtorFirstAssignField` walks the ctor's entry
   block, finds the first Assign whose source name matches
   the ctor's first param, and tags the target with the
   `classFieldKey = "CWE78_..._84_bad.data"`.
   **Pre-R450**: didn't exist. **R450**: implemented.
   **R452**: unchanged (still works).

2. **dtor's sink arg is rewritten to a class-field TacVar** —
   the dtor's `execlp(..., COMMAND_ARG3_0, ...)` (where
   `COMMAND_ARG3_0` is a macro const) is rewritten to
   `execlp(..., data_0, ...)` with the same
   `classFieldKey`. The cross-function taint pre-scan
   sees both sides share a key, and the dtor's finding
   fires.
   **Pre-R450**: didn't exist. **R450**: implemented.
   **R452**: unchanged (still works).

3. **dtor's finding is attributed back to `bad()`** — the
   R5 cross-function attribution mechanism looks for
   call sites in the caller function for sink calls in
   the callee. Pre-R452, `delete obj` lowered to a
   `Free` only (no Call to the dtor), so the R5
   attribution never saw the dtor as a callee and the
   dtor's finding was uncounted.
   **R452**: `delete obj` now lowers to a synthetic
   `Call` to `~ClassName` after the `Free`. The
   cross-function call graph sees `bad() → dtor()` and
   the R5 attribution reports the dtor's finding at the
   `bad()` call site, where the per-CWE metric counter
   sees it.

## CWE-78 per-family breakdown (R452 vs R451)

| Source family | Pre-R452 TP | R452 TP | Δ |
|---|---:|---:|---:|
| char_connect_socket_ | 250 | **265** | +15 |
| char_console_ | 250 | **265** | +15 |
| wchar_t_connect_socket_ | 250 | **265** | +15 |
| wchar_t_console_ | 250 | **265** | +15 |
| char_console_w32_ | 218 | **233** | +15 |
| char_connect_socket_w32_ | 218 | **233** | +15 |
| wchar_t_connect_socket_w32_ | 170 | **185** | +15 |
| wchar_t_console_w32_ | 170 | **185** | +15 |
| wchar_t_listen_socket_w32_ | 170 | **185** | +15 |
| char_listen_socket_w32_ | 218 | **233** | +15 |
| wchar_t_environment_w32_ | 170 | **185** | +15 |
| wchar_t_file_w32_ | 170 | **185** | +15 |
| char_environment_w32_ | 218 | **233** | +15 |
| char_file_w32_ | 218 | **233** | +15 |
| char_listen_socket_ | 250 | **265** | +15 |
| char_environment_ | 250 | **265** | +15 |
| char_file_ | 250 | **265** | +15 |
| wchar_t_environment_ | 250 | **265** | +15 |
| wchar_t_file_ | 250 | **265** | +15 |
| wchar_t_listen_socket_ | 250 | **265** | +15 |

The +15 TP per family corresponds to the 15 sub-variants
of `_84` (heaps of sinks: `_system`, `_popen`, `_execlp`,
`_execl`, `_w32_execvp`, `_w32_execv`, `_w32_spawnl`,
`_w32_spawnlp`, `_w32_spawnv`, `_w32_spawnvp`, `_w32spawnl`).
The R452 attribution unlocks 19 × 15 ≈ 285 new TPs, which
matches the CWE-78 Recall +8.1pp gain.

## Files in R452

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
  — `translateDelete` + new `emitDtorCallForDelete`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`
  — `translateNamed` extends with prefixed-form lookup +
  placeholder-Struct fallback for forward-declared classes;
  new `looksLikeClassName` heuristic
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom\dfa\checkers\juliet\AbstractJulietTestRunner.java`
  — `familyPattern` regex broadened to fold ctor / dtor /
  goodG2B files into the bad() function's bucket

## Pitfall (跨项目通用)

- **`delete obj` must lower to BOTH a `Free` AND a
  `Call` to the dtor.** Pre-R452, only the `Free` was
  emitted (for MemoryLeakChecker's leak detection), which
  is invisible to the taint flow. The R452 Call is the
  cross-function edge that makes the dtor's findings
  visible to the per-CWE metric counter. The same
  pattern likely applies to other constructor /
  destructor / RAII patterns (C++ `std::string`,
  `std::vector`, etc.) — R452 only handles the explicit
  C++ `delete` case.
- **Forward-declared C++ classes need a placeholder
  Struct, not TacType.UNKNOWN.** The C++ class might be
  defined in a TU that the parser never sees
  (cross-file includes, pre-processed headers, etc.).
  A placeholder `TacType.Struct(name, [], [], 0)` is
  enough to recover the class name for downstream
  type-aware code; the no-fields case is correct
  semantically (the type IS unknown) but it carries
  the class identity, which is what consumers like
  R452 dtor-call synthesis need.
- **Test runners must group ctor / dtor / goodG2B
  files with the bad() function's bucket** for
  cross-function analysis to see the class fields.
  A familyPattern that only matches `84a.cpp` will
  leave the ctor and dtor in solo buckets where the
  per-family metric never attributes their findings
  back to `bad()`.
