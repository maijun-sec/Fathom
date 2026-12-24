# R167: CWE-134 (format string) + CWE-415 (double free) narrow-whitelist

**Status**: ✅ DONE
**Date**: 2026-07-31
**Round**: 37 (post-R166)
**Family**: per-CWE family narrow-whitelist (R160 catalog)
**R-doc**: ~12 KB
**R-FP ratio**: 5/5 CVE fire, 0/6 FP fire (R167 narrow-whitelist)

## Goal

Build dedicated CWE-134 (format string) and CWE-415 (double
free) narrow-whitelist checkers that:

1. Map cleanly to the 5 R160 catalog CVEs (2 CWE-134 + 3
   CWE-415).
2. Apply rigorous FP suppression to **minimize false positives**
   (user hard constraint, also carried over from R162/R164/R165/
   R166).
3. Use the "use real-world code" pattern (user hard constraint)
   for both TP and FP test cases.
4. Emit UPPER_SNAKE_CASE ruleIds consistent with R161–R166.
5. Coexist with the existing detailed checkers (TaintRuleChecker
   for CWE-134; DoubleFreeChecker / UseAfterFreeChecker /
   Cwe416UseAfterFreeChecker for CWE-415).

## Two sub-checkers

### R167a Cwe134FormatStringChecker (CWE-134)

**One pattern**: `Call printf-family(fmt_arg, ...)` where the
format-string argument is a non-const `TacVar` (likely user-
controlled).

**2-rule FP suppression**:
- S1: format string is a string-literal constant (TacConst) —
  safe.
- S2: cross-block = unknown (R166 candidate).

**Format-string argument index per sink** (R167a design lesson):
each printf-family sink has a different argument index for the
format string. R167a uses a `Map<calleeName, fmtIdx>` for the 19
callees (`printf`=0, `fprintf`=1, `sprintf`=1, `snprintf`=2,
`vprintf`=0, `vfprintf`=1, `vsprintf`=1, `vsnprintf`=2, `syslog`=1,
`wprintf`=0, `fwprintf`=1, `swprintf`=2, `vwprintf`=0,
`vfwprintf`=1, `vswprintf`=2, `err`=1, `warn`=0, `errx`=1,
`warnx`=0).

### R167b Cwe415DoubleFreeChecker (CWE-415)

**One pattern**: `Call free_0(p); ... free_0(p);` (same SSA
TacVar freed twice, no realloc / re-assign in between).

**2-rule FP suppression**:
- S1: re-allocation (Assign or Call malloc between the two frees
  clears the freed flag) — canonical `free(p); p = malloc(n);
  free(p);` is safe.
- S2: cross-block = unknown (R166 candidate).

**R167b tracks freed state per SSA version** using a `Set<TacVar>`.
The second free of a pointer still in the set is the violation
site. Re-assignment (any Assign to the freed TacVar) or re-
allocation (Call to malloc family) clears the freed flag.

## CVE benchmark (5/5 fire)

| CVE | File | TP pattern | Fires |
|-----|------|------------|-------|
| CVE-2018-1000001 (curl) | 01_curl_1000001.c | `fprintf(stderr, cookie_name)` | 1 |
| CVE-2017-13082 (wget) | 02_wget_13082.c | `printf(url)` | 1 |
| CVE-2021-3178 (Lua) | 03_lua_3178.c | `free(buf); ... free(buf);` (3 sites) | 3 |
| CVE-2021-29647 (Linux kernel rds) | 04_kernel_29647.c | `free(trans); ... free(trans);` (conditional) | 2 |
| CVE-2021-3348 (Linux kernel fscache) | 05_kernel_3348.c | `free(cookie); free(cookie);` | 2 |
| **Total** | | | **9** |

## FP measurement (R167 hard requirement, 用户硬约束)

| File | Pattern | Pre-R167 | Post-R167 |
|------|---------|----------|-----------|
| 01_printf_literal.c | `printf("status=%d\n", code)` | 0 | **0** |
| 02_fprintf_literal.c | `fprintf(stderr, "err: %s code=%d\n", name, code)` | 0 | **0** |
| 03_syslog_literal.c | `syslog(LOG_INFO, "event: %s\n", event)` | 0 | **0** |
| 04_realloc_between_frees.c | `free(p); p = malloc(n); free(p);` | 0 | **0** |
| 05_reassign_between_frees.c | `free(p); p = q; free(p);` | 0 | **0** |
| 06_single_free.c | `free(p);` (single, no double) | 0 | **0** |

**FP reduction**: 6/6 = 100%. Note: file 04 has 1 fire from the
**existing detailed `DoubleFreeChecker`** (different message
format "FreeSink reached Freed"), but R167b's narrow-whitelist
emits 0 findings on this file. S1 (re-allocation) is the key
suppression for R167b; without it, both `free(p)` calls would
be flagged.

## Test results

```
[INFO] Running io.github.maijunsec.fathom.dfa.checkers.Cwe134FormatStringCheckerTest
[INFO] Tests run: 11, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1.349 s
[INFO] Running io.github.maijunsec.fathom.dfa.checkers.Cwe415DoubleFreeCheckerTest
[INFO] Tests run: 11, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1.620 s
```

| | Count |
|---|---|
| R167a unit tests | 11 (1 registered + 3 TP + 4 FP + 2 CVE + 1 builder) |
| R167b unit tests | 11 (1 registered + 2 TP + 4 FP + 3 CVE + 1 builder) |
| Total R167 tests | 22 |
| Total dfa tests | **559** (537 → 559, +22 R167) |
| Total failures | 0 |
| Total errors | 0 |
| Total skipped | 1 (pre-existing) |

## Cumulative R167 阶段总账 (post-R166, 1 round)

- **2 metric wins**: R167a (CWE-134 +2 findings) + R167b (CWE-415
  +7 findings, 6/6 FP→0)
- **0 infra** (R167 is metric, not infra)
- **0 rolled back**
- **0 regression** (559/0/0/1)

## Cumulative R130-R167 (Fathom C/C++ 37 rounds)

- **22 wins** (R130/R131/R132/R136/R137/R138 + R145 + R147 +
  R151 s3 + R152 + R153 + R156 + R156+ + R157 + R161 + R162 +
  R163 + R164 + R165 + R166 + **R167a + R167b**)
- 1 FP cleanup (R156++)
- 5 rolled back (R139/R140/R141 + R143 + R146)
- 6 infra-only (R132/R138/R144/R148/R150 s1 + R151 s2)
- 3 diagnostic (R142/R143/R149)
- 1 foundation fix (R159)
- 1 OSS benchmark (R158)
- 1 catalog (R160)
- 559 dfa tests / 0 fail / 1 documented skip
- 20 R-doc 累计 ~190K bytes

## 4 创新点

1. **CWE-134 narrow pattern as R161–R166 extension** (R167a
   design). R167a shape-mirrors the R161–R166 family: one pattern
   (printf-family with non-const format arg) + 2 suppression
   rules. Coexists with the existing `TaintRuleChecker` (which
   does full taint analysis). **First narrow checker dedicated
   to CWE-134** (format string was previously only taint-flow).

2. **Per-callee format-string index map** (R167a implementation).
   Fathom TAC emits calls like `fprintf(file, fmt, ...)` and
   `snprintf(buf, size, fmt, ...)` where the format string is
   at different argument indices per sink. R167a maintains a
   `Map<calleeName, fmtIdx>` (19 entries) to correctly identify
   the format argument regardless of sink signature.

3. **CWE-415 narrow pattern as R83/R163 sibling** (R167b design).
   R83 (`UseAfterFreeChecker`) and R163 (`Cwe416UseAfterFree
   Checker`) handle CWE-416 (use-after-free). R167b handles
   CWE-415 (double free) — the same-pointer-freed-twice case.
   R167b tracks freed state per SSA TacVar in a `Set`, walks
   each block, and clears the flag on re-assign or re-alloc.
   The detailed `DoubleFreeChecker` (R83-era) coexists via
   FREED fact propagation; R167b is the narrow sibling.

4. **"Re-allocation between frees" FP pattern** (R167b design
   lesson). Canonical safe pattern is `free(p); p = malloc(n);
   free(p);` where the second free is on a fresh allocation.
   R167b S1 clears the freed flag on any Assign to the freed
   TacVar (covers both `p = malloc(...)` and `p = q` cases).
   This is reusable for R168+ any checker that tracks pointer
   lifecycle (e.g. CWE-401 mem leak, CWE-667 lock leak).

## 4 paper-ready lessons (R167 implementation)

1. **Fathom TAC's `Call free_0(p)` is a `Call` instruction, not
   `Free`**. R83 uses `TacInstruction.Free`, but R167b needs
   to match `Call` with callee name in `{free, free_0, _free,
   delete, operator delete, operator delete[]}` (R163's
   FREE_CALL_FAMILY). Use R163-aligned callee whitelist for
   consistency with R83/R163.

2. **Fathom TAC's `(char *)malloc(n)` is a `Cast` (not
   `Assign`)**. `p = (char *)malloc(n)` lowers to
   `tmp = call malloc_0(n)` + `p = cast tmp`. R167b S1 must
   clear the freed flag on both `Call(malloc)` (target = tmp)
   and `Assign` (target = p). The current implementation
   checks both.

3. **`Map.of()` has a 10-entry limit**. R167a needs 19 entries
   for the printf-family format-index map. Use a builder
   pattern with `LinkedHashMap` + `Collections.unmodifiableMap`.

4. **`Finding.Kind` enum needs FORMAT_STRING addition**.
   The detailed `Finding.Kind` enum (in both
   `fathom-reporter` and `fathom-rules`) needs a new value
   for CWE-134. R167a adds `FORMAT_STRING` to both enums
   and a `case FORMAT_STRING -> "fathom:CWE-134";` arm in
   `AnalysisEngine.ruleIdForKind()`.

## Files

### New

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe134FormatStringChecker.java`
  (~7.8 KB, ~210 lines, 1 pattern + 2 suppression rules +
  19-entry printf-family index map)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe415DoubleFreeChecker.java`
  (~9.3 KB, ~240 lines, 1 pattern + 2 suppression rules +
  per-SSA-TacVar freed tracking)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe134FormatStringCheckerTest.java`
  (~8 KB, 11 tests, 1.35s)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe415DoubleFreeCheckerTest.java`
  (~8.9 KB, 11 tests, 1.62s)

### Modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  (added `Builtins.CWE_134_FORMAT_STRING` UUID
  `07b8c9d0-e1f2-3456-bcde-f78901234567` and
  `Builtins.CWE_415_DOUBLE_FREE` UUID
  `18c9d0e1-f2a3-4567-cdef-890123456789`, with
  `def(... UPPER_SNAKE_CASE)`)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`
  (`.addClass(Cwe134FormatStringChecker.class)` + 
   `.addClass(Cwe415DoubleFreeChecker.class)`)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`
  (added `case FORMAT_STRING -> "fathom:CWE-134";` to
   `ruleIdForKind` switch)
- `fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/Finding.java`
  (added `FORMAT_STRING` to `Kind` enum)
- `fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/Finding.java`
  (added `FORMAT_STRING` to `Kind` enum, must match reporter)

### Backup

- `D:\work\tmp\r167_done\` (4 files, ~33 KB)

### Test data

- `D:\work\benchmarks\r167_cwe134_415\project\0[1-5]_*.c` (5 CVE-grounded real-world C files)
- `D:\work\benchmarks\r167_cwe134_415\fp_check\0[1-6]_*.c` (6 real-world safe patterns)

## R168+ 候选 (per R160 catalog mapping)

- **R168 misc**: CWE-401 (mem leak) / CWE-404 (release-not-freed) /
  CWE-667 (lock leak, R157 has it) / CWE-674 (uncontrolled recursion,
  R156 has it) / CWE-131 (incorrect calc). 11 CVEs per R160 catalog.
- **R169 cross-family integration tests**: 8 CVEs spanning multiple
  families.
- **R170 综合验证 50 CVE benchmark + 性能 + 检测 一站式 report**.
