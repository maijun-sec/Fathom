# R453 CWE-122 C++ `new T[N]` size recovery (2026-08-10) — Cycle 16

**Status**: CWE-122 net win, no regression.

## Headline

| Metric              | R452 baseline (Cycle 15) | **R453 (Cycle 16)** | Δ |
|---------------------|-------------------------:|-------------------:|---:|
| CWE-122 Precision   | 55.9%                    | **58.2%**          | **+2.3pp** |
| CWE-122 Recall      | 42.3%                    | **47.2%**          | **+4.9pp** |
| CWE-122 Time        | 860s                     | 461s               | -399s (-46%) |
| CWE-78 / 190 / 191  | (R452 baseline)          | (R452 baseline)    | **0** regression |
| CWE-78 Precision    | 89.9%                    | 89.9%              | 0 |
| CWE-78 Recall       | 79.7%                    | 79.7%              | 0 |
| CWE-190 Precision   | 71.4%                    | 71.4%              | 0 |
| CWE-190 Recall      | 92.7%                    | 92.7%              | 0 |
| CWE-191 Precision   | 79.3%                    | 79.3%              | 0 |
| CWE-191 Recall      | 92.2%                    | 92.2%              | 0 |

Per-family CWE-122 gains (cpp_dest_*):

| Source family       | R452 TP | **R453 TP** | Δ |
|---------------------|--------:|------------:|---:|
| `cpp_dest_char_`    | 0       | **42**      | **+42** |
| `cpp_dest_wchar_t_` | 0       | **42**      | **+42** |
| CWE-122 overall TP  | 2875    | **3087**    | +212 |

## Why CWE-122 cpp_dest_* was 0/0 pre-R453

The CWE-122 `cpp_dest_char_` family (Juliet C++ testcases) is the
canonical heap-buffer-overflow pattern:

```cpp
void CWE122_Heap_Based_Buffer_Overflow__cpp_dest_char_cat_01::bad() {
    char * data = new char[50];                 // <-- 50-byte heap buffer
    char source[100];
    memset(source, 'C', 99);
    source[99] = '\0';
    strcat(data, source);                        // <-- OOB: 99 chars into 50-byte dest
    printLine(data);
    delete data;
}
```

The OOB checker (OutOfBoundsChecker) needs to know the bound (50)
on the destination `data` to fire the strcat path. The bound is
read from the `BufferSizeSummary`, which walks the IR and records
sizes from:

- `Alloca` instructions (stack arrays)
- `Call` to `alloca/ALLOCA` (stack allocators)
- `Call` to `malloc/calloc/realloc/operator new` (heap allocators)
- The TacVar's type (for declared arrays, post-Mem2Reg)
- `Alloc` instructions (R453: C++ `new T[N]`)

Pre-R453, the TAC builder's `translateNew(ICPPASTNewExpression ne)`
emitted the allocation as `alloc_0 = new T()` — the `[N]` dimension
was silently dropped. So:

```tac
alloc_0 = new char()      // pre-R453 — type was Pointer(char), no [N]
```

The `BufferSizeSummary.addVarSizeFromIns` saw `Alloc alloc_0` with
type `Pointer(char)`. The `arrayLength(t)` helper walks:

- `Array` → returns length ✓
- `Pointer` → recurses on pointee
- `Struct/Union` → returns sizeBytes
- else → null

For `Pointer(char)`, the pointee is `char` (Primitive) → `arrayLength`
returns null → no size recorded.

The OOB checker's strcat path then queried `summary.sizeOf(data_2)`
which walked the Assign chain `data_2 = alloc_0` and folded the size
from `alloc_0`'s `sizesByName` (which was empty) and from
`alloc_0.type()` (which was `Pointer(char)` → null). So bound=UNKNOWN
and the path bailed.

## R453 IR fix

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
— `translateNew` now:

1. Detects `ne.isArrayAllocation()` (operator `new[]`)
2. Translates the single array dimension expression
3. If the dimension is a constant `Number` (e.g. `50`), embeds
   `[N]` in the typeName (`char[50]`) AND re-types the dst TacVar
   as `Pointer(Array(elementType, N))` so `arrayLength(t)` recovers
   `N` without re-parsing the typeName.

The re-typing uses `new TacOperand.TacVar(name, version, type)` to
preserve the SSA identity — only the type changes; the version
stays the same so the rest of the IR (Assign, Cast, etc.) keeps
referring to the same var.

```java
if (ne.isArrayAllocation()) {
    IASTExpression[] dims = ne.getNewTypeIdArrayExpressions();
    if (dims != null && dims.length == 1) {
        TacOperand dimOp = translate(dims[0]);
        if (dimOp instanceof TacOperand.TacConst dc
                && dc.value() instanceof Number n
                && n.longValue() > 0) {
            constArraySize = n.longValue();
            typeName = typeName + "[" + constArraySize + "]";
        }
    }
}
TacOperand.TacVar dst = ctx.freshVersion("alloc",
        typeMapper.fromCDTType(ne.getExpressionType()));
if (constArraySize != null) {
    TacType elementType = dst.type() instanceof TacType.Pointer pp
            ? pp.pointee() : TacType.UNKNOWN;
    dst = new TacOperand.TacVar(
            dst.name(), dst.version(),
            new TacType.Pointer(
                    new TacType.Array(elementType, constArraySize), 0));
}
ctx.emit(new TacInstruction.Alloc(dst, typeName, args));
```

`BufferSizeSummary.addVarSizeFromIns` already had a generic Alloc
branch; R453 verified it reads the size from `acDst.type()` via
`arrayLength(acDst.type())` which now correctly returns `N` for the
sized `Pointer(Array(T, N))` type.

## Test runner attribution fix (the rabbit hole)

Pre-R453, even with the IR fix, the per-family metric showed 0 TP for
`cpp_dest_char_cat_`. The reason: the C++ source declares
`void bad()` / `void goodG2B()` as bare short names (no CWE prefix).
The test runner's CWE-prefixed regex
`(CWE\d+_\w+?)_(\d+)([a-z]?)_?(\w*)\(` doesn't match `bad()` /
`goodG2B()`. The `runOne` path already had an R84 shortName fallback
(line 537-541) for this case.

The `runFamily` path (multi-file buckets like `_81_/_82_/_83_/_84_`
sub-variants) had the same gap, but only mattered for the cpp_dest_
CWE-122 _84 family — and the _84 sub-variants were previously
showing 0 TP regardless, so fixing runFamily didn't help the
headline number.

For the `cpp_dest_char_` _01.._18 / _31.._34 sub-variants, every file
is its own family (solo bucket) → `runOne` is called → R84 fallback
works → bad="bad" → metric counts.

For `_84_` families (e.g. CWE78 _84 ctor/dtor), the cwe-prefixed
scan picks up the dtor's cwe-prefixed function name → family has a
valid bad → metric counts.

So the R453 test-runner change is only relevant for families that
are BOTH C++ AND lack cwe-prefixed function declarations AND go
through `runFamily` (not `runOne`). That's a small slice.

## Pitfall: `shortNames.addAll(shortFns)` for `runFamily` is a
**regression for CWE-78/190/191**

While testing R453, I first added
`shortNames.addAll(shortFns)` in the runFamily scan to make
`countFile`'s shortNames extension (R30) work for C++ families.
This pulled `goodG2B` / `goodB2G` into shortNames, and the
`countFile` extension added them to goodNames.

For CWE-78/190/191 (C files with cwe-prefixed functions), this
extension over-matched findings on the cwe-prefixed goodG2B /
goodB2G functions, inflating FPs and FNs:

| CWE    | R452 baseline | R453 (shortNames enabled, RUN FAMILY) | R453 (shortNames disabled) |
|--------|---------------|---------------------------------------|----------------------------|
| CWE-78 P  | 89.9%     | 85.9% (regressed -4.0pp)               | 89.9% (matches R452)        |
| CWE-78 R  | 79.7%     | 71.8% (regressed -7.9pp)               | 79.7% (matches R452)        |
| CWE-190 P | 71.4%     | 69.1% (regressed -2.3pp)               | 71.4% (matches R452)        |
| CWE-190 R | 92.7%     | 88.1% (regressed -4.6pp)               | 92.7% (matches R452)        |
| CWE-191 P | 79.3%     | 76.7% (regressed -2.6pp)               | 79.3% (matches R452)        |
| CWE-191 R | 92.2%     | 88.1% (regressed -4.1pp)               | 92.2% (matches R452)        |

**Final state**: `shortNames.addAll(shortFns)` is left disabled in
`runFamily` (commented out with the rationale). The CWE-122
cpp_dest_ gain is preserved because the `runOne` path's R84 fallback
(line 537-541) covers the solo-bucket case (which is what
`cpp_dest_char_cat_01..18` / `cat_31..34` actually are — each
cat_NN is its own family, not a multi-file bucket).

## Files in R453

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
  — `translateNew` recovers `[N]` from C++ `new T[N]` and re-types
  the dst TacVar as `Pointer(Array(T, N))`.
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java`
  — confirmed `addVarSizeFromIns` correctly reads the sized type
  via the existing `arrayLength` helper; added package-private
  test-only accessors `arrayLengthPublic(TacType)` and
  `sizeOfPublicForDebug(TacVar, TacFunction)` for the regression
  test.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R453Cwe122CppDestSizeRegressionTest.java`
  — NEW regression test asserting:
    1. The IR's Alloc dst carries `Pointer(Array(char, 50))` for
       `new char[50]`.
    2. `BufferSizeSummary.sizeOf(data_2)` returns 50 (via
       pointsToByName chain).
    3. OutOfBoundsChecker fires ≥1 finding on `bad()`'s strcat.
    4. OutOfBoundsChecker fires 0 findings on `goodG2B()` (100-byte
       dest, 99-byte source = safe).
    5. The goodG2B alloc is `char[100]` (also R453-sized).
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`
  — `runFamily` shortName fallback for `bad`/`good` (only fires
  when cwePrefixed scan found nothing — no effect on CWE-78/190/191).
  `shortNames.addAll(shortFns)` was added and then **disabled**
  (see Pitfall above).

## Cross-project lessons (C/C++ IR + size tracking)

1. **`new T[N]` must preserve the dimension at the type level, not
   just in the textual name.** The `arrayLength(TacType)` helper
   walks `Array → length`, `Pointer → recurse on pointee`. A
   `Pointer(char)` (no Array inside) is unresolvable. Re-typing the
   dst as `Pointer(Array(T, N))` lets the size propagate without
   any string parsing downstream.

2. **The test runner's per-family metric is sensitive to the
   function-name routing.** For C++ files with bare `void bad()` /
   `void goodG2B()` (no CWE prefix), the CWE-prefixed regex misses
   them. The R84 shortName fallback (line 537-541) covers `runOne`
   (solo buckets). `runFamily` (multi-file buckets) needs a parallel
   fallback, but the shortNames extension in `countFile` (R30) is a
   footgun for C files with cwe-prefixed goods — it inflates FPs
   by routing short names like "goodG2B" into goodNames when the
   family also has the cwe-prefixed goodG2B. The fix is to disable
   the runFamily shortName population (R453) and rely on the
   cwe-prefixed scan to populate bad/goods for the multi-file case.

3. **Per-file countFile doesn't run per-file — it iterates the
   shared reporter.** The reporter accumulates findings across the
   whole family, and each per-file `countFile` checks whether
   *any* finding matches that file's bad/good. So if a finding is
   emitted on the dtor `~CWE78_..._84_bad` but badNames has the
   cwe-prefixed form `CWE78_..._84_bad`, the badNames regex
   (via `expandFamilyNames` tilde-prefixed variants) catches it.
   This is what makes the R452 ctor/dtor attribution work.

4. **Test flakiness is real.** Running the same Juliet test
   twice in a row can give slightly different TP/FP numbers due to
   the Z3 query cache (R450) state, the parallel solver, and the
   per-function worklist ordering. Always run a focused test (e.g.
   s01 sub-corpus) for fast feedback, and only trust the full
   corpus run for the headline number.

5. **When debugging "engine fires but metric shows 0", check the
   test runner's countFile first, not the engine.** The engine
   can correctly emit a finding on a function, but if the test
   runner's per-family metric doesn't include that function in
   `badNames` / `goodNames`, the finding is invisible to the
   metric. The diagnostic test for R453
   (`R453Cwe122CppDestSizeRegressionTest`) shows the right
   pattern: run the engine, check the reporter's findings, and
   separately check `BufferSizeSummary.sizeOf` to verify the
   size info is recovered.

## Diagnostic test output (R453 pre-fix verification)

```
[OOB checker on cpp_dest_char_cat_01.cpp]
  Alloc  alloc_0 type=Pointer(Array(char, 50)) size=50
  Alloca source_0 type=char[100] size=100
  Call strcat args=[data_2, source_0] bound(dst)=50 strlenBound(src)=99
  Finding: fathom:CWE-121 fn=bad (1 finding on bad)
  Pre-R453: bound=UNKNOWN, no path added (0 findings on bad)
  Post-R453: bound=50, strlenBound=99, 99 >= 50 → path added
```

## Headline number (R453 final)

**CWE-122: P 55.9% → 58.2% (+2.3pp), R 42.3% → 47.2% (+4.9pp)**
**+84 TPs in `cpp_dest_char_` / `cpp_dest_wchar_t_` (42 each)**
**CWE-78/190/191: 0 regression from R452**
**R450 Z3 cache gives -399s (-46%) vs the R452 860s baseline**
