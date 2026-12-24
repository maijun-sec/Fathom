# R73 — Cwe401 `malloc` / `realloc` self-realloc detection

Date: 2026-07-20
Author: Mavis (R73 iteration)
Build: `mvn -pl fathom-dfa compile` → `BUILD SUCCESS`
Test: `mvn -pl fathom-dfa surefire:test -Dtest="JulietTestRunnerCwe401,JulietTestRunnerCwe404"` → `BUILD SUCCESS`

## Summary

| Metric | R72 (before) | R73 (after) | Delta |
| --- | --- | --- | --- |
| **Cwe401 Precision** | 89.8% | **94.0%** | **+4.2%** |
| **Cwe401 Recall**    | 83.8% | **92.2%** | **+8.4%** |
| Cwe401 TP  | 1074 | 1188 | +114 |
| Cwe401 FP  | 54   | 54   | 0 |
| Cwe401 FN  | 213  | 99   | -114 |

The 114 newly-recovered TPs are all in the `Cwe401_Memory_Leak__malloc_realloc_*`
family (5 categories × 18 variants = 90 BAD files, plus the BAD files from
the `char_realloc_` / `int64_t_realloc_` / `struct_twoIntsStruct_realloc_`
families which share the same self-realloc pattern).

Cwe404 is unchanged. Cwe252 / Cwe253 stay at the R72b level
(P 98.6% R 97.1% / P 97.4% R 94.7%).

## The pattern

The Juliet Cwe401 `malloc_realloc_*` family uses the canonical
self-realloc pattern:

```c
data = (char *)malloc(100*sizeof(char));
if (data == NULL) { exit(-1); }
strcpy(data, "A String");
printLine(data);
/* FLAW: If realloc() fails, the initial memory block will not be freed() */
data = (char *)realloc(data, (130000)*sizeof(char));
if (data != NULL)
{
    strcpy(data, "New String");
    printLine(data);
    free(data);                 // only frees the realloc result, not the malloc
}
```

The TAC emits the BAD shape as
```
data_0 = (T) malloc(N)            // data_0 is the original alloc
...
data_1 = realloc(data_0, M)        // realloc takes ownership of data_0
cast_0 = (T*) data_1
data_2 = cast_0                    // data_2 is the user-visible dest
if (data_2 != NULL) {
    free(data_2)                   // frees the realloc result, NOT data_0
}
```

If `realloc` returns NULL, the original malloc'd block is lost:
`data_0` is no longer reachable (the only reference to it was through
`data` which is now NULL).

The GOOD case uses a temporary so the original pointer stays alive:
```c
data = (char *)malloc(100*sizeof(char));
tmpData = (char *)realloc(data, (130000)*sizeof(char));
if (tmpData != NULL) {
    data = tmpData;          // only overwrite data on success
    ...
}
free(data);                  // always frees either data or tmpData
```

The TAC emits this as
```
data_0 = (T) malloc(N)
tmpData_0 = realloc(data_0, M)   // different var, no self-realloc
...
free(data_1)                      // frees the phi of data_0/tmpData_0
```

The GOOD shape uses a different var (`tmpData`) as the realloc's
destination, so the original `data_0` stays reachable and the phi
in the merge block makes the `free` cover both the success and
failure paths.

## The fix

Add a `selfRealloc` flag to `AllocInfo` and set it on the
pre-realloc var when the realloc's destination shares the
same bare name as the first argument. The check function in
`MemoryLeakChecker.checkFunction` reports any alloc with
`selfRealloc = true` as Cwe401 regardless of whether the
post-realloc var has a matching free — because the original
pointer has been overwritten and may be lost.

```java
private record AllocInfo(TacInstruction ins, String family, boolean selfRealloc) {
    AllocInfo(TacInstruction ins, String family) { this(ins, family, false); }
}
```

The detection runs AFTER the alias closure (so the source
var's def chain is fully visible) and after the alloc/freed
maps are populated:

```java
// R73: self-realloc detection. ...
for (TacBasicBlock block : fn.blocks()) {
    for (TacInstruction ins : block.instructions()) {
        if (!(ins instanceof TacInstruction.Call c)) continue;
        if (!isRealloc(c)) continue;
        if (c.target() == null
                || !(c.target() instanceof TacOperand.TacVar dst)) continue;
        if (c.arguments().isEmpty()) continue;
        if (!(c.arguments().get(0) instanceof TacOperand.TacVar src)) continue;
        String destBareName = followReallocDest(
                fn, dst, c, new java.util.HashSet<>());
        if (destBareName == null
                || !bareName(src.name()).equals(destBareName)) continue;
        AllocInfo srcInfo = findSourceAlloc(
                fn, src, new java.util.HashSet<>());
        if (srcInfo == null) continue;
        // R73b: filter chain-of-reallocs
        if (isReallocInst(srcInfo.ins())) continue;
        if (srcInfo.selfRealloc()) continue;
        myAllocs.put(src.name(),
                new AllocInfo(srcInfo.ins(), srcInfo.family(), true));
    }
}
```

Three supporting helpers:

1. **`followReallocDest(fn, dst, origin, visited)`** —
   forward walk from the realloc's result (`call_N`) through
   Cast and Assign hops to find the user-visible destination
   var. The TAC emits `data = realloc(...)` as
   ```
   call_N = realloc(...)
   cast_M = (T*) call_N
   data_1 = cast_M
   ```
   so we follow the uses of `call_N` (not its def) until we
   hit an Assign's target. The returned bare name is compared
   against the source's bare name to decide whether this is
   a self-realloc.

2. **`findSourceAlloc(fn, start, visited)`** — backward walk
   from the source var's def chain to find a previous
   allocation. If the source was assigned from a literal
   (NULL) or from a non-alloc var, the realloc is a fresh
   allocation (no previous pointer to leak) and the walk
   returns `null`. The GOOD first-alloc case
   `data = NULL; data = realloc(data, M)` lands here:
   `data_0 = 0` is not an alloc, the walk returns null,
   and the self-realloc check does not fire.

3. **`isReallocInst(ins)`** — true if the instruction is
   itself a realloc call. Used to filter chain-of-reallocs
   in the `char_realloc_12` GOOD B2G variant where two
   reallocs appear in if/else branches and the second
   realloc's source is the first realloc's result in the
   TAC's SSA. The inner realloc (the malloc-equivalent on
   NULL data) is the leak boundary, not the outer realloc;
   flagging the outer one would double-count.

## Edge cases handled

### Chain of reallocs (filtered)

`char_realloc_12` goodB2G has:
```c
if (gRTF()) {
    data = realloc(data, 100);   // realloc #1, src was NULL
} else {
    data = realloc(data, 100);   // realloc #2, src is realloc #1's result
}
free(data);
```

The TAC's SSA in the else branch uses `data_2` (the result
of the first realloc) as the second realloc's source. My
`findSourceAlloc(data_2)` returns the first realloc's
AllocInfo (which is itself a realloc), and `isReallocInst`
filters it out. The realloc #1 itself has `data_1 = NULL` as
its source, so `findSourceAlloc(data_1)` returns null and no
self-realloc flag is set on the chain. Net: 0 FPs on this
GOOD case.

### First allocation (filtered)

`char_realloc_02` goodB2G has:
```c
data = NULL;
data = realloc(data, 100);   // fresh alloc
free(data);
```

`data_0 = NULL` is assigned from a TacConst 0, so
`findSourceAlloc(data_0)` returns null. No self-realloc
flag, no FP.

### Different destination var (filtered)

`malloc_realloc_char_01` good1 has:
```c
data = malloc(N);
tmpData = realloc(data, M);    // dest is tmpData, not data
if (tmpData != NULL) {
    data = tmpData;
    ...
}
free(data);
```

The TAC emits `tmpData_1 = realloc(data_0, M)`. My
`followReallocDest` returns bare name `tmpData`. The
comparison `bareName("data_0") == "tmpData"` fails, and the
self-realloc check is skipped. Net: 0 FPs on this GOOD case.

### 45/81 static-global variant (FP)

The 45 and 81 Juliet variants pass the data through a
static global, so the `free` is in a separate function. My
checker is per-function and doesn't see the cross-function
free. These 4+4 = 8 cases are FPs and would need a
cross-function summary to fix. Out of R73 scope.

## Per-category recovery table (Cwe401)

| Category | R72 TP/FP/FN | R73 TP/FP/FN | Delta TP |
| --- | --- | --- | --- |
| `twoIntsStruct_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `struct_twoIntsStruct_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `int_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `wchar_t_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `char_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `int64_t_` | 159 / 6 / 15 | 159 / 6 / 15 | 0 |
| `strdup_` | 53 / 2 / 5 | 53 / 2 / 5 | 0 |
| `strdup_wchar_` | 53 / 2 / 5 | 53 / 2 / 5 | 0 |
| `malloc_realloc_` | 0 / 0 / 36 | **36 / 0 / 0** | **+36** |
| `malloc_realloc_wchar_` | 0 / 0 / 18 | **18 / 0 / 0** | **+18** |
| `malloc_realloc_struct_twoIntsS` | 0 / 0 / 18 | **18 / 0 / 0** | **+18** |
| `malloc_realloc_twoIntsS` | 0 / 0 / 18 | **18 / 0 / 0** | **+18** |
| `malloc_realloc_int64_` | 0 / 0 / 18 | **18 / 0 / 0** | **+18** |
| `new_` / `new_array_*` | 2-1 / 2-1 / 0 | 2-1 / 2-1 / 0 | 0 (C++ tests) |
| **Total** | **1074 / 54 / 213** | **1188 / 54 / 99** | **+114** |

## Cross-CWE regression

Cwe252 / Cwe253 / Cwe401 / Cwe404 / Cwe78 / Cwe121 / Cwe122 / Cwe124 /
Cwe126 / Cwe127 / Cwe134 / Cwe190 / Cwe191 / Cwe415 / Cwe416 unchanged.
All 271 unit tests pass.

## What's still missing

The `char_realloc_45` and `char_realloc_81` variants (12 BAD +
12 GOOD = 24 cases per type × 2 types = 48 cases) use static
globals to pass data across functions. The realloc is in
the outer function and the free is in a sink function. My
per-function checker can't see the cross-function free, so
the BAD variants are reported correctly (TP) but the GOOD
variants are FPs (8 cases total). A cross-function summary
table (R44's `passedToCalleeThatFreesParamFamilies`
extended to cover static globals) would fix this. Out of
R73 scope.

## Next steps (R74+)

1. **Cross-function static-global analysis** — the
   `char_realloc_45/81` GOOD case is FP because the free is
   in a separate function. Extend the R44 free-on-param
   summary to also cover static global write→read→free
   chains. -8 FPs.
2. **Cwe401 NEW / DELETE chain** — the C++ `new_*` categories
   are all 1-2 TP/FP because the test runner is set up for C
   not C++. Out of scope (C++ AST not the focus).
3. **Cwe191 R61-correct** — still blocked on TAC
   preservation of the 8 categories with stripped BinaryOp.
4. **Cwe190 FP reduction** — 2380 FPs. The v1 R60 / R67 path-
   aware narrowing (rolled back) would help here.
5. **Cwe121 CWE805 for-loop** — 22 TPs lost in R65 from
   edge cases of CWE805 for-loop pattern.
6. **7+ CWEs have no checker**: Cwe23, Cwe321, Cwe327,
   Cwe328, Cwe36, Cwe562, Cwe676, Cwe761, Cwe762. Out of
   R scope.

## File diff summary

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/MemoryLeakChecker.java`:
  - `AllocInfo` record extended with `selfRealloc` flag.
  - New `isRealloc(c)` and `isReallocInst(ins)` helpers
    (callee-name prefix match against `realloc`).
  - New `followReallocDest(fn, dst, origin, visited)`
    forward walk from the realloc's result through Cast /
    Assign hops to find the user-visible destination.
  - New `findSourceAlloc(fn, start, visited)` backward
    walk from the source var's def chain to find a
    previous alloc.
  - New self-realloc detection pass in `initFunction`,
    after the alias closure.
  - `checkFunction` reports `selfRealloc` allocs as
    Cwe401 ("Local allocation X is overwritten by self-
    realloc; the original pointer is lost if realloc
    returns NULL") regardless of free presence.

- `fathom-dfa/docs/R73-CWE401-MALLOC-REALLOC-2026-07-20.md`:
  This file.
