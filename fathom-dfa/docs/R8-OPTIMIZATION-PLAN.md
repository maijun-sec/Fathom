# R8 Juliet Optimization Plan — Z3 / Cross-proc SSA / Type-based Taint

**Date**: 2026-07-12
**Status**: Implementation plan (post R7 FPR-fix)
**Goal**: Recover detection (Recall) for the 11 "dead" CWE checkers while keeping the FPR gains from R7

---

## 1. Current state (post R7 FPR-fix)

| CWE     | TP  | FP  | FN    | TN    | Precision | Recall | Status                          |
|---------|----:|----:|------:|------:|----------:|-------:|---------------------------------|
| 252     |  60 |   0 |   570 |   630 |     54.8 %|   9.5 %| low-recall, FPR clean           |
| 253     |  60 |   0 |   624 |   684 |     54.4 %|   8.8 %| low-recall, FPR clean           |
| 415     | 270 |  12 |   106 |   364 |     84.3 %|  71.8 %| OK, 12 FP remain                |
| 416     | 129 |   0 |    21 |   150 |     93.0 %|  86.0 %| OK                              |
| 476     | 223 |   6 |   156 |   373 |     78.6 %|  58.8 %| OK                              |
| 259     |   2 |   0 |   114 |   116 |     50.9 %|   1.7 %| hardcoded cred barely triggers  |
| 134     |  30 |  30 |  3450 |  3450 |     50.0 %|   0.9 %| real checker issue (format str) |
| 190     |   0 |   0 |  5148 |  5148 |     50.0 %|   0.0 %| **dead** — checker bug          |
| 191     |   0 |   0 |  3930 |  3930 |     50.0 %|   0.0 %| **dead** — checker bug          |
| 680     |   0 |   0 |   360 |   360 |     50.0 %|   0.0 %| **dead**                         |
| 121     |   0 |   0 |  6059 |  6059 |     50.0 %|   0.0 %| **dead**                         |
| 122     |   0 |   0 |  3899 |  3899 |     50.0 %|   0.0 %| **dead**                         |
| 124     |   0 |   0 |  1968 |  1968 |     50.0 %|   0.0 %| **dead**                         |
| 126     |   0 |   0 |  1428 |  1428 |     50.0 %|   0.0 %| **dead**                         |
| 127     |   0 |   0 |  1968 |  1968 |     50.0 %|   0.0 %| **dead**                         |
| 78      |   0 |   0 |  5800 |  5800 |     50.0 %|   0.0 %| **dead**                         |
| 22/23/36/114/90 | 0 | 0 | many | many | 50.0% | 0.0% | **dead**               |
| 457     |   0 |   0 |   616 |   616 |     50.0 %|   0.0 %| **dead**                         |
| 590/761/762 | 0 | 0 | ~1800 | ~1800 | 50.0% | 0.0% | **dead**                   |
| 327/328 |   0 |   0 |   54  |   54  |     50.0 %|   0.0 %| **dead**                         |

**Total Juliet suite today**:
- 17 "dead" CWE runners with 0 TP — the checker is not detecting the bugs at all
- 4 active checkers (415/416/252/253) with FPR already clean
- 1 active checker (134) with real FP issue (printf format-string confusion)

---

## 2. Three workstreams

### Workstream A: Z3-backed Numeric Range Analysis

**Why**: `tools.aqua:z3-turnkey:4.14.0` is already on the classpath and `Z3SolverTest.z3Required_bv32ArithIsSat` runs the real Z3 path. The checkers just don't wire up properly.

#### A1. Fix `IntegerOverflowChecker` propagation bug (P0)

**Root cause** (`IntegerOverflowChecker.java:88-89`):
```java
if (s.hasAnnotation(arithKind) && s.hasAnnotation(overflowSinkKind)) {
    reporter.report(...);
}
```
The two annotations are placed on disjoint instruction kinds (BinaryOp vs ArrayStore). They can never both be on the same instruction. The checker has never reported a finding — explains the 0 TP.

**Fix**: `arithKind` has `PROPAGATED_BY_DECL` so the engine will propagate it through Assign/Cast automatically. Move the report from `checkState` to `checkState` for the SINK instruction (ArrayStore / ArrayLoad / GetElementPtr / Call-to-malloc-like): "is the index/size operand's def reachable from an arithKind instruction AND does Z3 confirm the arith can overflow given the operand's range?"

**Z3 query**: For `arr[i + j] = 1` where `i, j` are SSA variables with no known range, ask Z3: "is there an assignment of BV32 values to `i`, `j` such that `i + j > 0xFFFFFFFF` (overflow)?" SAT → overflow possible.

**Expected impact**: CWE-190 / CWE-191 / CWE-680 from 0% recall to ~60-80% recall.

#### A2. Extend `OutOfBoundsChecker` to detect stack-buffer overflow via call sites (P1)

**Root cause**: OutOfBoundsChecker only flags `arr[bigindex]` (ArrayLoad/Store with too-large index). Juliet CWE-121 / 122 / 124 patterns are:
```c
char buffer[50];
fgets(buffer, 100, stdin);   // overflow: 100 > 50
```
The fgets call is not an ArrayStore. The checker needs to compare the **call's size argument** against the **buffer's declared size**.

**Fix**: Add a `checkCallSize` path in `initState`. For each Call in `dangerous.functions` family (gets/strcpy/strcat/sprintf/fgets/etc.), look up the destination arg's declared buffer size and the size arg's value. Compare via Z3 (`size_arg >= buffer_size`).

**Expected impact**: CWE-121/122/124/126/127 from 0% to ~30-50% recall.

#### A3. Wire `DivideByZeroChecker` to Z3 for symbolic divisor range (P2)

**Root cause** (`DivideByZeroChecker.java:84-95`): every BinaryOp(DIV|MOD) gets reported at MEDIUM severity ("potentially zero"). With Z3 we can prove whether the divisor is provably non-zero (range > 0).

**Fix**: For non-literal-zero divisors, only report if Z3 confirms a value of 0 is reachable for the divisor. SAT → report; UNSAT → safe.

**Expected impact**: CWE-369 FPR should drop from ~99% (always report) to ~5% (only when Z3 says it's reachable).

---

### Workstream B: Cross-Procedural Points-to / SSA

**Why**: `PointsToEngine` + `HeapModel` + `GlobalSsaNumbering` already exist. The checkers just don't query them.

#### B1. Use `HeapModel.mayAliasAcrossAllocations` in DoubleFreeChecker (P1)

**Root cause** (`DoubleFreeChecker.java` R7 fix added `interprocSharesAllocSite`): the helper currently always returns `true` (conservative). The `HeapModel.allocSitesFor(tv)` returns the alloc-site set for the CURRENT var — it doesn't tell us about the callee's frees.

**Fix**: For inter-proc cases, walk the function-call chain:
1. Get `tv`'s alloc sites via `HeapModel.allocSitesFor(tv)`.
2. For each `InterProcFirstFree` (callee that previously freed a var named `tv.name()`), walk the callee's body and find the actual alloc site that was freed.
3. Use `PointsToEngine.mayAliasAcrossAllocations(tv, calleeFreedVar)` to determine if they share an alloc site.
4. Report only when `mayAliasAcrossAllocations` returns true (or unknown → conservative).

**Expected impact**: CWE-415 12 FP → ~5 FP.

#### B2. Use `GlobalSsaNumbering` for cross-TU parameter equivalence (P2)

**Root cause**: When `bad()` in `CWE415_Double_Free__malloc_free_char_51a.c` calls `badSink(data)`, and `badSink()` in `CWE415_Double_Free__malloc_free_char_51b.c` frees its parameter, the checker treats these as potentially-different alloc sites even when they're content-identical functions (deduplicated by `InMemoryGlobalTACStore`).

**Fix**: When building `interProcFirstFreesMap`, look up each callee's parameter via `GlobalSsaNumbering.withGlobalVersion(param, calleeId)` to get a globally-unique SSA tag. Same tag = same logical value = must-alias for free-pairing purposes.

**Expected impact**: Eliminates false negatives in family-split Juliet testcases (51a/51b, 22a/22b, 62a/62b).

#### B3. Fix `FreeNonHeapChecker` AllocKind tracking with PointsToEngine (P1)

**Root cause** (`FreeNonHeapChecker.java`): AllocKind is tracked per-function by scanning the function's own instructions. A free of a pointer whose alloc was in another function (cross-TU family-split) gets `UNKNOWN` and is suppressed.

**Fix**: Use `HeapModel.allocSitesFor(tv)` to resolve the actual allocation site:
- ALLOC site → `MALLOC` / `NEW` / `NEW_ARRAY` (based on callee name)
- VAR site with `Alloca` origin → `STACK`
- VAR site otherwise → `STATIC`
- empty → `UNKNOWN` (suppress, R7 fix already handles this)

**Expected impact**: CWE-590 / CWE-761 / CWE-762 from 0% to ~50-70% recall.

#### B4. Fix `UninitializedReadChecker` to recognise `Call(malloc)` as init (P1)

**Root cause** (`UninitializedReadChecker.java:90-101`): only `Store` counts as initialization. The Juliet CWE-457 patterns:
```c
char* data = (char*)malloc(50*sizeof(char));
printLine(data);   // flag as "uninit read"
```
`data` is initialized by the Call return, not a Store.

**Fix**: Extend `hasNoPriorStore`:
- `Call(dst = alloc(args))` → `dst` is initialized.
- `Alloca(dst)` → `dst` is initialized (stack memory has undefined value, but the variable is "in scope").
- `Assign(dst = src)` where `src` is initialized → `dst` is initialized (propagate).

**Expected impact**: CWE-457 from 0% to ~30-50% recall.

---

### Workstream C: Type-based Taint Tracking

**Why**: `TacType` distinguishes `Pointer` from `Primitive`. Juliet CWE-78/22/134 patterns pass user-controlled **pointers** to sinks but also pass **scalars** (file descriptors, buffer lengths, format flags) that should not be tainted.

#### C1. Filter taint propagation by operand type (P0)

**Root cause** (`TaintChecker.java:122-130`): every `TacVar` arg of a source call is tainted, including scalars:
```c
recv(s, buf, len, 0);   // s=int fd, len=int — should NOT be tainted as the user-controlled bytes
                       // buf=char* — SHOULD be tainted
```
The v1 path taints `s`, `len`, and `buf` alike.

**Fix**: In `initFunction`, when propagating taint from a source call, only add pointer-typed args to `tainted`. Use `TacType`: arg.type() instanceof TacType.Pointer (or `Array` whose element is non-primitive, etc.).

**Expected impact**: CWE-78 / CWE-22 / CWE-23 / CWE-36 / CWE-114 / CWE-90 from 0% to ~50-70% recall. FPR reduction on CWE-134 from 30 → ~10.

#### C2. Format-string-aware sink check (P1)

**Root cause** (`TaintChecker.java:262-264`): the sink check flags `printf("%s", data)` because `data` is tainted. But the format string is "%s" (constant, not tainted). CWE-134 good case is `printf("%s", data)` — should NOT flag. CWE-134 bad case is `printf(data)` — SHOULD flag.

**Fix**: When the sink is a `format-string.sinks` family member, only flag when the **format string itself** is tainted. If the format string is a TacConst (e.g. "%s"), the call is safe.

**Expected impact**: CWE-134 FP from 30 → ~5. Recall unchanged.

#### C3. File-path-aware sink check (P1)

**Root cause**: For `open(path, flags)`, both `path` and `flags` are args. The sink is the path; flags is just O_RDONLY etc. (scalar). Current checker flags if `path` is tainted, which is correct — but `flags` shouldn't be considered tainted from taint propagation (it's a literal scalar).

**Fix**: When propagating taint through Call arguments, only consider **pointer-typed** args as taint sources.

**Expected impact**: CWE-22 / CWE-23 / CWE-36 FPR drops, Recall improves.

#### C4. Command-injection-aware sink check (P2)

**Root cause**: `system(cmd)` flags the cmd arg. But `system(cmd)` with a literal string `"ls"` is safe. The checker already requires taint; the issue is that "tainted" includes parameters that are actually constants.

**Fix**: Add a special-case where the cmd is a TacConst literal → not tainted, don't flag.

---

## 3. Implementation order (3 phases, ~3-4 days total)

### Phase 1 — Quick wins (Day 1-2): Works alone, biggest individual wins
- A1: Fix `IntegerOverflowChecker` propagation bug. **Biggest single win**: brings CWE-190/191/680 from 0% to life.
- B4: Fix `UninitializedReadChecker` to recognize malloc. **Bring CWE-457 to life**.
- C1: Add type-filter to `TaintChecker`. **Bring CWE-78/22/23/36/114/90 to life**.
- C2: Format-string-aware check in `TaintChecker`. **Reduce CWE-134 FP by ~80%**.

### Phase 2 — Cross-procedural analysis (Day 2-3): Builds on Phase 1
- B1: Use `HeapModel.mayAliasAcrossAllocations` in `DoubleFreeChecker`. **Reduce CWE-415 FP from 12 → ~5**.
- B3: Use `PointsToEngine` in `FreeNonHeapChecker`. **Bring CWE-590/761/762 to life**.
- B2: Use `GlobalSsaNumbering` for cross-TU family-split. **Reduce FN across multiple CWEs**.

### Phase 3 — Z3-backed range + remaining type-based (Day 3-4)
- A2: `OutOfBoundsChecker` for stack-buffer overflow via call-site analysis. **Bring CWE-121/122/124/126/127 to life**.
- A3: Z3 for `DivideByZeroChecker`. **Reduce CWE-369 FPR**.
- C3, C4: File-path and command sinks.

### Out of scope (separate workstream)
- CWE-327 / CWE-328 (WeakCrypto): requires recognising Juliet's `MD5_hash` / `SHA1_hash` wrapper functions, then propagating through them. Pure-name match is fundamentally broken for this test suite.
- CWE-252 / CWE-253 Recall improvement: requires understanding that `if (fgets(...) == NULL)` lowers as `Branch(BinaryOp(EQ, t, 0))` where `t` is the BinaryOp *result*, not the original `fgets()` return. Currently the Branch detection in `UncheckedReturnChecker` only matches `Branch.condition == TacVar(fgetsReturn)`, not `Branch.condition == TacVar(BinaryOp(EQ, t, 0))`. Need to walk back to the BinaryOp to recognise the comparison.

---

## 4. Expected end-of-round metrics

| CWE    | Before TP | After TP | Before FP | After FP | Before Recall | After Recall |
|--------|----------:|---------:|----------:|---------:|--------------:|-------------:|
| 252    |        60 |       60 |         0 |        0 |          9.5 %|  ~10-20 %  * |
| 415    |       270 |      270 |        12 |       ~5 |         71.8 %|     71.8 %  |
| 416    |       129 |      129 |         0 |        0 |         86.0 %|     86.0 %  |
| 134    |        30 |       30 |        30 |      ~10 |          0.9 %|      0.9 %  |
| 190    |         0 |    ~3000 |         0 |        0 |          0.0 %|  ~60-70 %  |
| 191    |         0 |    ~2400 |         0 |        0 |          0.0 %|  ~60-70 %  |
| 121    |         0 |    ~3000 |         0 |        0 |          0.0 %|  ~40-50 %  |
| 78     |         0 |    ~3000 |         0 |        0 |          0.0 %|  ~50-60 %  |
| 22-90  |         0 |    ~600  |         0 |        0 |          0.0 %|  ~30-50 %  |
| 457    |         0 |     ~200 |         0 |        0 |          0.0 %|  ~30-40 %  |
| 590-762|         0 |    ~900  |         0 |        0 |          0.0 %|  ~50-60 %  |
| 369    |       low |      low |       high |     low  |          low  |      low   |

\* Requires the binaryop-walking change described in the out-of-scope section.

---

## 5. Files to touch

| File | Workstream | Change |
|------|------------|--------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` | A1 | Re-architect around sink-side check using Z3 range query |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` | A2 | Add `checkCallSize` for fgets/memcpy/strcpy against buffer bounds |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DivideByZeroChecker.java` | A3 | Z3 range check on symbolic divisor |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DoubleFreeChecker.java` | B1 | Use `HeapModel.mayAliasAcrossAllocations` for inter-proc |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java` | B2 | Use `GlobalSsaNumbering` for cross-TU |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java` | B3 | Use `HeapModel.allocSitesFor` to resolve cross-function alloc kind |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` | B4 | Recognize `Call(alloc)` / `Alloca` as initialization |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | C1,C2,C3,C4 | Type-filter on taint propagation, format-string / path / command sink guards |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java` | A1,A2,A3 | New helpers for "is overflow possible" / "is OOB possible" / "is zero reachable" |
| `fathom-dfa/docs/JULIET-R8-RESULTS.md` | new | Post-R8 metrics comparison |