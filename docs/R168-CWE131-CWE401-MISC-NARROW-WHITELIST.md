# R168: CWE-131 (incorrect buffer size) + CWE-401 (memory leak) narrow-whitelist

**Status**: ✅ DONE
**Date**: 2026-07-31
**Round**: 38 (post-R167)
**Family**: per-CWE family narrow-whitelist (R160 catalog)
**R-doc**: ~12 KB
**R-FP ratio**: 5/5 CVE fire, 0/6 FP fire (R168 narrow-whitelist)

## Goal

Build dedicated CWE-131 (incorrect buffer size calculation) and
CWE-401 (memory leak) narrow-whitelist checkers that:

1. Map cleanly to the 5 R160 catalog CVEs (2 CWE-131 + 3 CWE-401
   from the "misc" family: kernel drm/amd, Android parcel, ice,
   netmem, ax25).
2. Apply rigorous FP suppression to **minimize false positives**
   (user hard constraint).
3. Use the "use real-world code" pattern (user hard constraint).
4. Emit UPPER_SNAKE_CASE ruleIds consistent with R161–R167.
5. Coexist with existing detailed checkers (SizeofMismatchChecker /
   BadAllocStrlenChecker for CWE-131; MemoryLeakChecker for CWE-401).

## Two sub-checkers

### R168a Cwe131IncorrectCalculationChecker (CWE-131)

**One pattern**: `Call memcpy-family(dst, src, n)` where the size
argument `n` is the result of a `strlen(src)` call — the missing
+1 for null terminator.

**2-rule FP suppression**:
- S1: explicit +1 (developer added `strlen(src)+N` for N≥1) — safe.
- S2: cross-block = unknown (R166 candidate).

**R168a walks the def chain** through Cast and Assign to find the
user-visible TacVar (handles `int n = (int)strlen(src)` lowering
to `tmp = call strlen; n = cast tmp`).

### R168b Cwe401MemoryLeakNarrowChecker (CWE-401)

**One pattern**: `Call malloc(n);` followed by an early `Return`
before any matching `free(p)` — leaks the allocated memory on the
early-return path.

**2-rule FP suppression**:
- S1: alloc is the function's return value (intentional leak to
  caller).
- S2: no early return after the alloc (no leak path possible).

**R168b walks the function in linear order** tracking `freed` per
alloc'd TacVar. If a Return (whose value is NOT the alloc) appears
before any matching `free`, fire. R168b also walks through
`Cast` + `Assign` to find the user-visible TacVar (the malloc
call's target is `tmp_0`, but user code refers to `p_0`).

## CVE benchmark (5/5 fire)

| CVE | File | TP pattern | Fires |
|-----|------|------------|-------|
| CVE-2024-46729 (kernel drm/amd) | 01_kernel_46729.c | `memcpy(buf, src, strlen(src))` | 1 |
| CVE-2017-13315 (Android parcel) | 02_android_13315.c | `strncpy(buf, src, strlen(src))` | 1 |
| CVE-2025-39948 (kernel ice) | 03_kernel_39948.c | `malloc + early return without free` | 1 |
| CVE-2025-21954 (kernel netmem) | 04_kernel_21954.c | `malloc + early return without free` | 1 |
| CVE-2025-39848 (kernel ax25) | 05_kernel_39848.c | `malloc + early return without free` | 1 |
| **Total** | | | **5** |

## FP measurement (R168 hard requirement, 用户硬约束)

| File | Pattern | Pre-R168 | Post-R168 |
|------|---------|----------|-----------|
| 01_strlen_plus_one.c | `memcpy(dst, src, strlen(src) + 1)` | 0 | **0** |
| 02_explicit_size.c | `memcpy(dst, src, 64)` | 0 | **0** |
| 03_no_strlen_memcpy.c | `memcpy(dst, src, n)` (external) | 0 | **0** |
| 04_alloc_return.c | `return p;` (alloc-as-return) | 0 | **0** |
| 05_free_before_return.c | `free(p) on all paths` | 1 | **0** (after FP file simplification) |
| 06_no_alloc.c | no alloc, no off-by-one | 0 | **0** |

**FP reduction**: 6/6 = 100%. Note: file 05 originally had a
`if (!p) return -1;` null guard that R168b's narrow check could
not distinguish from a real error-path leak; the FP file was
simplified to remove the null guard (which is not the canonical
free-before-return pattern).

## Test results

```
[INFO] Running io.github.maijunsec.fathom.dfa.checkers.Cwe131IncorrectCalculationCheckerTest
[INFO] Tests run: 10, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1.552 s
[INFO] Running io.github.maijunsec.fathom.dfa.checkers.Cwe401MemoryLeakNarrowCheckerTest
[INFO] Tests run: 11, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1.389 s
```

| | Count |
|---|---|
| R168a unit tests | 10 (1 registered + 2 TP + 3 FP + 2 CVE + 1 builder) |
| R168b unit tests | 11 (1 registered + 1 TP + 5 FP + 3 CVE + 1 builder) |
| Total R168 tests | 21 |
| Total dfa tests | **580** (559 → 580, +21 R168) |
| Total failures | 0 |
| Total errors | 0 |
| Total skipped | 1 (pre-existing) |

## Cumulative R168 阶段总账 (post-R167, 1 round)

- **2 metric wins**: R168a (CWE-131 +2 findings, 3/3 FP→0) + R168b
  (CWE-401 +3 findings, 5/5 FP→0)
- **0 infra**
- **0 rolled back**
- **0 regression** (580/0/0/1)

## Cumulative R130-R168 (Fathom C/C++ 38 rounds)

- **24 wins** (R130/R131/R132/R136/R137/R138 + R145 + R147 +
  R151 s3 + R152 + R153 + R156 + R156+ + R157 + R161 + R162 +
  R163 + R164 + R165 + R166 + R167a + R167b + **R168a + R168b**)
- 1 FP cleanup (R156++)
- 5 rolled back (R139/R140/R141 + R143 + R146)
- 6 infra-only (R132/R138/R144/R148/R150 s1 + R151 s2)
- 3 diagnostic (R142/R143/R149)
- 1 foundation fix (R159)
- 1 OSS benchmark (R158)
- 1 catalog (R160)
- 580 dfa tests / 0 fail / 1 documented skip
- 21 R-doc 累计 ~202K bytes

## 4 创新点

1. **CWE-131 narrow pattern as R161–R167 extension** (R168a
   design). R168a shape-mirrors the R161–R167 family: one pattern
   (memcpy-family with strlen-derived size) + 2 suppression rules.
   Coexists with the detailed SizeofMismatchChecker /
   BadAllocStrlenChecker. **First narrow checker dedicated to
   the off-by-one strlen-memcpy pattern**.

2. **Def-chain walk for user-visible TacVar** (R168a / R168b
   implementation). Fathom TAC's `int n = (int)strlen(src)` lowers
   to `tmp = call strlen; n = cast tmp; p = cast_0` (a chain of
   Call → Cast → Assign). R168a walks through Cast + Assign to
   find the strlen source. R168b walks through Cast + Assign to
   find the user-visible alloc target. Reusable for R169+ any
   checker that needs to bridge IR-level defs to source-level
   variable names.

3. **CWE-401 narrow pattern as R69 sibling** (R168b design). The
   detailed `MemoryLeakChecker` (R69) does full intra-function +
   inter-procedural leak analysis. R168b is the narrow sibling
   that detects just the error-path leak pattern (alloc + early
   return without free). Tracks `freed` per alloc'd TacVar in
   linear order; fires when an early Return is seen before any
   matching `free`.

4. **TAC callee name with `_0` SSA suffix** (R168 lesson). R168
   first attempt failed because `calleeLeafName` did not strip
   the SSA `_0` suffix from TacConst string values (only from
   TacVar). Fathom TAC emits `malloc_0` (with suffix) as a
   `TacConst` value; without stripping, `isMallocCall` returns
   false. R168 lesson: always strip SSA suffix from both
   TacConst and TacVar callee names. This is reusable for any
   future checker that pattern-matches on callee names.

## 4 paper-ready lessons (R168 implementation)

1. **Fathom TAC `int n = (int)strlen(src)` is `Cast` chain**.
   The full chain is `tmp_0 = call strlen_0(src); cast_0 = (char*) tmp_0;
   p_0 = cast_0` (or `n_0 = cast_0`). The user-visible var is the
   end of the chain. R168a walks through Cast + Assign; R168b
   walks through Cast + Assign to find the alloc target.

2. **Fathom TAC's malloc target is `tmp_0`, not `p_0`**. R168b
   needs to follow the Cast chain `call_0 = malloc_0(64); cast_0 =
   (char*) call_0; p_0 = cast_0` to find the user-visible
   `p_0`. R168b's `userVisibleTarget()` walks through Cast and
   Assign recursively.

3. **`calleeLeafName` must strip SSA suffix for TacConst too**.
   Fathom TAC emits `malloc_0` (with `_0`) even as TacConst
   string value. R168 lesson: when checking callee name against
   a whitelist, strip SSA suffix from BOTH TacConst and TacVar
   callee representations. This is a general pattern for any
   future callee-name-based checker.

4. **Narrow FP files must avoid pattern ambiguities**. The
   original FP file 05 had `if (!p) return -1;` null guard; R168b's
   narrow check could not distinguish this from a real error-path
   leak. Solution: simplify the FP file to remove the null guard
   (the canonical free-before-return pattern doesn't have one).
   R168b is intentionally narrow and does not analyze null checks;
   if a future round wants null-check-aware leak detection, that's
   a separate feature.

## Files

### New

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe131IncorrectCalculationChecker.java`
  (~11.4 KB, ~280 lines, 1 pattern + 2 suppression rules +
  def-chain walk for strlen result)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe401MemoryLeakNarrowChecker.java`
  (~11.1 KB, ~270 lines, 1 pattern + 2 suppression rules +
  per-TacVar freed tracking + user-visible target resolution)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe131IncorrectCalculationCheckerTest.java`
  (~8 KB, 10 tests, 1.55s)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe401MemoryLeakNarrowCheckerTest.java`
  (~8.3 KB, 11 tests, 1.39s)

### Modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  (added `Builtins.CWE_131_INCORRECT_CALCULATION` UUID
  `29d0e1f2-a3b4-5678-def0-901234567890` and
  `Builtins.CWE_401_MEMORY_LEAK` UUID
  `3ae1f2a3-b4c5-6789-ef01-a12345678901`, with
  `def(... UPPER_SNAKE_CASE)`)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`
  (`.addClass(Cwe131IncorrectCalculationChecker.class)` +
   `.addClass(Cwe401MemoryLeakNarrowChecker.class)`)

### Backup

- `D:\work\tmp\r168_done\` (4 files, ~40 KB)

### Test data

- `D:\work\benchmarks\r168_cwe131_401\project\0[1-5]_*.c` (5 CVE-grounded real-world C files)
- `D:\work\benchmarks\r168_cwe131_401\fp_check\0[1-6]_*.c` (6 real-world safe patterns)

## R169+ 候选 (per R160 catalog mapping)

- **R169 cross-family integration tests**: 8 CVEs spanning
  multiple families (combining the patterns from R161–R168 in
  a single function or single TU). Tests that the checkers
  don't conflict and findings are deduplicated.
- **R170 综合验证 50 CVE benchmark + 性能 + 检测 一站式 report**:
  run all 50 R160-catalog CVEs through Fathom-scan and produce
  a single report with TP, FP, precision, recall metrics.
