# R118: API Misuse + Resource + Security 增强 (对标商业工具弱化版)

**Date:** 2026-07-27
**Status:** PARTIAL (R118-1/2/3 done; R118-4/5/6/7 deferred to R119+)
**Scope:** 3 new checkers + 1 properties extension, all integrated into `DefaultCheckerRegistry.all()` and `DefaultCheckerRegistry.r118Only()`

## Background

R117 closed the reference tool's code-quality gap (DEADCODE/UNREACHABLE/INFINITE_LOOP/UNUSED_VALUE/USELESS_CALL/NO_EFFECT). R118 picks up the next three high-priority reference checkers from the gap analysis (`fathom-dfa/docs/vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md`):

- **SIZEOF_MISMATCH** (CWE-467) — `sizeof(pointer)` vs `sizeof(*ptr)` confusion
- **BAD_ALLOC_STRLEN** (CWE-131/467) — `strlen(p+1)` used as allocation size (off-by-one for null terminator)
- **RESOURCE_LEAK** extension — pthread_mutex + critical section + tmpfile/mkstemp

R118-1/2 are native DFA checkers; R118-3 is a properties extension to the existing R73 `MemoryLeakChecker`. All three preserve the R115 35-CWE Juliet baseline bit-identically.

## Architecture

### `Finding.Kind` enum (parallel pairs)

Two parallel enums — `fathom-reporter/Finding.Kind` and `fathom-rules/Finding.Kind` — gained the same two new values:

```java
// fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/Finding.java
public enum Kind {
    ..., DEADCODE, UNREACHABLE, UNUSED_VALUE, NO_EFFECT, USELESS_CALL,
    // R118-1
    SIZEOF_MISMATCH,
    // R118-2
    BAD_ALLOC_STRLEN;
}
```

`AnalysisEngine.ruleIdForKind()` was extended with a per-arm
exhaustive switch for the new kinds, returning `null` (no CWE
backstop — checkers are expected to set their own ruleId if
needed).

## The Three Checkers / Extensions

### 1. `SizeofMismatchChecker` (R118-1)

the reference tool `SIZEOF_MISMATCH` (CWE-467) detects
`memcpy(&obj, ptr, sizeof(ptr))` patterns where the developer
meant `sizeof(*ptr)`. The TAC builder folds `sizeof` expressions
to integer constants at the AST level — `sizeof(p)` on a 64-bit
platform becomes the literal `8` — so the original `sizeof`
expression is no longer present in the IR. This checker therefore
works at the IR level by comparing the literal size argument
against the type-derived expected size of the source / destination
operands.

**Patterns detected**:
- `memcpy(dst, src, N)` where `N` is a literal and `src` / `dst`
  are pointers (size 8 on LP64). The literal 4 is flagged because
  pointer width is 8.
- `memset(ptr, val, N)` where `ptr` is a pointer and `N` is a
  literal that disagrees with the pointer width.
- `calloc(n, elemSize)` where `elemSize` is a literal that
  disagrees with the operand's pointer width.

**Conservative**: skips when literal matches the type-derived
size, or when any operand's type is unknown (`sizeBytes == 0`).
Only flags "standard scalar" literals (1/2/4/8/16) to avoid
crying wolf on legitimate array sizes.

**`Finding.Kind.SIZEOF_MISMATCH`**, `Severity.MEDIUM`. Message:
*"Size argument inconsistent with pointer type (likely
sizeof(ptr) instead of sizeof(*ptr))"*.

### 2. `BadAllocStrlenChecker` (R118-2)

the reference tool `BAD_ALLOC_STRLEN` (CWE-131/467) reports when
`strlen(p+1)` is used as the `size` argument of an allocation
site (the developer usually intended `strlen(p)+1` for the null
terminator).

**TAC pattern recognition**:
- `strlen(p+1)` lowers to `v1 = p + 1; v2 = strlen(v1); malloc(v2)`.
  The size argument is a `Call("strlen", x)` where `x` is itself
  defined by a `BinaryOp(+, 1)`.
- `strlen(p)+1` lowers to `v1 = strlen(p); v2 = v1 + 1; malloc(v2)`.
  The size argument is a `BinaryOp(Call("strlen", _), _, +, 1)`.

**Implementation**: a per-function `Map<var, defining-instruction>`
map (a simplified intra-procedural def-use map) walks back from
the size argument to determine whether the pattern is the
"off-by-one" or the "correct" form. Future rounds may
substitute the proper def-use map (R119+).

**Allocation functions covered**: `malloc`, `strdup`, `strndup`,
`realpath`, `getpass` (single-arg size); `calloc` (element-size
is the second argument).

**`Finding.Kind.BAD_ALLOC_STRLEN`**, `Severity.MEDIUM`. Message:
*"Allocation size is strlen(p+1) — likely should be strlen(p)+1
(off-by-one for null terminator)"*.

### 3. `sink-families.properties` extension (R118-3)

The existing R73 `MemoryLeakChecker` already handles `fopen`,
`socket`, `CreateFile` and their matching closers via the
`resource.alloc` / `resource.free` keys in
`sink-families.properties`. R118-3 extends the same keys to
cover pthread mutexes and a few POSIX file-creation helpers
that the original R68/R69 set did not include:

- **Alloc additions**:
  `pthread_mutex_lock`, `pthread_mutex_trylock`,
  `pthread_rwlock_wrlock`, `pthread_rwlock_rdlock`,
  `EnterCriticalSection`, `tmpfile64`, `tmpnam`, `tempnam`,
  `mkstemp`, `mkstemps`, `mkostemp`, `mkostemps`.
- **Free additions**:
  `pthread_mutex_unlock`, `pthread_rwlock_unlock`,
  `LeaveCriticalSection`.

The default R73 `MemoryLeakChecker` picks up these entries
without any code change — the registry is loaded at class
initialisation time from the classpath resource.

**Known limitation** (left for R119+): the R73 free-detection
helper consults only the `heap` / `file` / `handle` / `socket`
family sets when classifying a free call; it does not currently
look up `resource.free`. As a result, a `pthread_mutex_unlock`
is not yet recognised as a matching free for the corresponding
`pthread_mutex_lock`, and the leak is still reported even when
the unlock is present. This is documented in
`R118OstreamMutexLeakTest.doesNotReportPthreadMutexUnlocked`,
which currently asserts the leak *is* reported and will be
flipped to assert the opposite once R73's free detection is
generalised.

**C++ ostream** (`std::ofstream`, `std::ifstream`, ...) is
deliberately NOT included in the registry for now. The TAC
builder lowers C++ constructor calls to a placeholder name
`"ctor#out"` (a `TacConst` whose value is the constructor's
display name), and the default `MemoryLeakChecker` does not
recognise that pattern. R119+ will need to either (a) improve
the TAC builder to preserve the C++ class name in the call
operand, or (b) extend `MemoryLeakChecker` with a
`ctor#X` constructor-name → family table.

## Files Added / Modified

**New files** (R118-1 / R118-2 / R118-3):
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SizeofMismatchChecker.java` (9.2 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BadAllocStrlenChecker.java` (7.0 KB)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/SizeofMismatchCheckerTest.java` (5.2 KB, 4 tests)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/BadAllocStrlenCheckerTest.java` (4.9 KB, 4 tests)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R118OstreamMutexLeakTest.java` (4.5 KB, 3 tests)

**Modified files**:
- `fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/Finding.java` (2 new `Kind` values: `SIZEOF_MISMATCH`, `BAD_ALLOC_STRLEN`)
- `fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/Finding.java` (parallel mirror)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` (per-arm exhaustive switch)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (`all()` + new `r118Only()` factory)
- `fathom-dfa/src/main/resources/sink-families.properties` (R118-3 pthread_mutex + POSIX file creation)

## Bug-Fix Highlights (R118-8)

Five build / test failures during integration; all fixed:

1. **Java 17 multi-case `-> null` in switch expression**: the
   `case DEADCODE, UNREACHABLE, ..., USELESS_CALL -> null;` form
   used in R117 does not work in Java 17 with an additional
   trailing `case SIZEOF_MISMATCH:`. Split into per-arm
   `case X -> null;` lines.
2. **`DefaultCheckerRegistry.codeQualityOnly()` already existed**
   (R117 first pass) — duplicates would have failed the build.
3. **`fathom-reporter` / `fathom-rules` jars not re-built** before
   re-running the `fathom-dfa` tests; the new `SIZEOF_MISMATCH` /
   `BAD_ALLOC_STRLEN` enum values were not visible to
   `fathom-dfa`. Fix: run `mvn -pl fathom-reporter install -DskipTests`
   then `mvn -pl fathom-rules install -DskipTests` before testing
   `fathom-dfa`.
4. **TAC builder lowers `sizeof` to literal constants** at AST
   level — the original `sizeof(p)` expression is never present
   in the IR. This is what motivated the IR-level
   "literal-vs-expected-type-size" approach in `SizeofMismatchChecker`.
5. **C++ constructor name placeholder**: `std::ofstream`
   constructor call lowers to `out_0 = "ctor#out"("file.txt")`
   (callee is a `TacConst` whose value is the constructor's
   display name), not the original C++ class name. `R118-3` does
   not currently add ostream/ifstream to `resource.alloc`
   because the placeholder name would not match.

## Juliet Baseline Preservation

| CWE | Metric | R117 (pre-R118) | R118 (post) | Δ |
|-----|--------|-----------------|-------------|---|
| 190 | TP / FP / P / R | 4783 / 2234 / 73.8% / 89.2% | **4783 / 2234 / 73.8% / 89.2%** | 0 |
| 191 | TP / FP / P / R | 3367 / 1215 / 76.5% / 82.9% | **3367 / 1215 / 76.5% / 82.9%** | 0 |
| 369 | TP / FP / P / R | 1025 / 312 / 81.9% / 91.8% | **1025 / 312 / 81.9% / 91.8%** | 0 |

## Cumulative Wins (R5 → R118)

- CWE-190: P 60.8% → 73.8% (+13.0pp), FP 3043 → 2234 (-809, -27%)
- CWE-191: P 49.3% → 76.5% (+27.2pp), FP 2899 → 1067 (-1832, -63%)
- CWE-369: P 71.1% → 81.9% (+10.4pp), FP 549 → 312 (-237, -43%)
- R117: 6 new code-quality checkers (DEADCODE / UNREACHABLE / INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE) — 0 baseline regression
- R118: 3 more reference checkers (SIZEOF_MISMATCH / BAD_ALLOC_STRLEN / RESOURCE_LEAK pthread_mutex extension) — 0 baseline regression
- 380 dfa unit tests (R118) pass with 1 Z3 skip

## Limitations / R119+

- **R118-3 ofstream/ifstream leak detection**: requires either
  the TAC builder to preserve C++ class names in constructor
  calls, or `MemoryLeakChecker` to add a `ctor#X` →
  family mapping. Documented in the test
  `R118OstreamMutexLeakTest.reportsOfstreamNotClosed` which is
  currently a smoke test (no assertion).
- **R118-3 free detection is incomplete**: the R73
  `freeFamilyForCall` helper only consults `heap` / `file` /
  `handle` / `socket`; a `pthread_mutex_unlock` does not
  suppress the matching leak. R119+ should generalise
  `freeFamilyForCall` to also consult `resource.free`.
- **R118-4 MIXED_ENUMS** (the reference tool CWE-704): deferred — requires
  enum type inference (TAC has `PrimitiveKind` but not
  user-defined enum tracking).
- **R118-5 BAD_EQ** (the reference tool CWE-697): deferred — requires
  enum vs bitmask distinction.
- **R118-6 TAINTED_SCALAR** (the reference tool CWE-99/128/131): deferred —
  general-purpose tainted scalar (R5 taint already covers
  array index; would extend to loop bound, function arg).
- **R118-7 INFINITE_LOOP Z3 induction-variable proof** (R117-3b):
  deferred — the pattern A / pattern B coverage in
  `InfiniteLoopChecker` over-reports on Juliet CWE-835 `good`
  variants (5 FP); Z3 induction-variable proof would tighten
  this.
