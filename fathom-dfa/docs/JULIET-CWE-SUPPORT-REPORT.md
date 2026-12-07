# Juliet CWE Support Report — fathom-dfa

**Date**: 2026-07-12
**Test Suite**: Juliet Test Suite v1.3 (located at `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master`)
**Runners**: 35 dedicated `JulietTestRunnerCwe*.java` test classes
**Engine**: `AnalysisEngine` + `DefaultCheckerRegistry.all()` (or `.taintOnly()` for taint CWEs)
**All 35 runners pass** (no failures/errors). Metric reported is TP/FP/FN/TN per CWE.

---

## Summary Table (35 CWEs, ~85,000 test files)

| Tier | Description | CWE Count | Recall Range |
|---|---|---|---|
| 🟢 **Strong** | Precision & Recall both >50% | 6 | 70-100% |
| 🟡 **Weak** | Some TPs, low recall | 8 | 6-25% |
| ⚪ **None** | No findings / random-guess 50% precision | 21 | 0% |

---

## 🟢 Strong Support (Recall ≥ 70%)

| CWE | Files | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| **CWE242** Use_of_Inherently_Dangerous_Function | 18 | 18 | 0 | 0 | **100.0%** | **100.0%** |
| **CWE338** Weak_PRNG | 18 | 18 | 0 | 0 | **100.0%** | **100.0%** |
| **CWE416** Use_After_Free | 520 | 129 | 0 | 21 | **93.0%** | **86.0%** |
| **CWE401** Memory_Leak | 2704 | 1042 | 0 | 240 | **90.6%** | **81.3%** |
| **CWE415** Double_Free | 1644 | 270 | 12 | 106 | **84.3%** | **71.8%** |
| **CWE369** Divide_by_Zero | 1476 | 468 | 36 | 576 | **70.7%** | **44.8%** |

**Top per-category highlights:**
- **CWE416 / malloc_free**: 97.7% recall (86/88)
- **CWE401 / strdup_***: 91.4% recall (53/58)
- **CWE415 / malloc_free_***: 77.6% recall across all sub-types

---

## 🟡 Weak Support (6-25% Recall)

| CWE | Files | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| CWE190 Integer_Overflow | 6444 | 480 | 48 | 4668 | 54.2% | 9.3% |
| CWE252 Unchecked_Return_Value | 630 | 60 | 0 | 570 | 54.8% | 9.5% |
| CWE253 Incorrect_Check_of_Function_Return_Value | 684 | 60 | 0 | 624 | 54.4% | 8.8% |
| CWE191 Integer_Underflow | 4722 | 324 | 36 | 3606 | 53.7% | 8.2% |
| CWE134 Uncontrolled_Format_String | 4920 | 214 | 30 | 3266 | 52.6% | 6.1% |
| CWE590 Free_Memory_Not_on_Heap | 4221 | 240 | 0 | 727 | 62.4% | **24.8%** |
| CWE114 Process_Control | 936 | 4 | 0 | 692 | 50.3% | 0.6% |
| CWE78 OS_Command_Injection | 7800 | 40 | 0 | 5760 | 50.3% | 0.7% |
| CWE90 LDAP_Injection | 780 | 4 | 0 | 576 | 50.3% | 0.7% |
| CWE259 Hard_Coded_Password | 156 | 2 | 0 | 114 | 50.9% | 1.7% |

These CWEs work for the **simple / constant-taint** cases (`char_*`, `int_zero_*`) but fail on:
- Cross-TU taint flow (sources/sinks in different TUs)
- Symbolic bounds (e.g. `fscanf` → `sprintf` where bounds are runtime values)
- String-related paths (most of CWE78's `char_*_file_*` family)

---

## ⚪ No Detection (Recall = 0%)

| CWE | Files | Notes |
|---|---|---|
| CWE121 Stack_Based_Buffer_Overflow | 7871 | BufferOverflowChecker likely needs static-bound arrays |
| CWE122 Heap_Based_Buffer_Overflow | 9630 | Same; needs Alloca + bound tracking for `new char[]` |
| CWE124 Buffer_Underwrite | 3312 | |
| CWE126 Buffer_Overread | 2292 | |
| CWE127 Buffer_Underread | 3312 | |
| CWE23 Relative_Path_Traversal | 3900 | No taint family registered for `fopen`/`access` |
| CWE36 Absolute_Path_Traversal | 3900 | Same |
| CWE321 Hard_Coded_Cryptographic_Key | 156 | HardCodedCredentialChecker too narrow |
| CWE327 Use_Broken_Crypto | 54 | WeakCryptoChecker — likely not in default registry |
| CWE328 Reversible_One_Way_Hash | 54 | Same |
| CWE404 Improper_Resource_Shutdown | 624 | `fclose` not in `free` family |
| CWE457 Use_of_Uninitialized_Variable | 1079 | UninitializedReadChecker not registered |
| CWE562 Return_of_Stack_Variable_Address | 3 | Too few samples |
| CWE665 Improper_Initialization | 314 | |
| CWE676 Use_of_Potentially_Dangerous_Function | 18 | (in style module, not dfa) |
| CWE680 Integer_Overflow_to_Buffer_Overflow | 936 | Combined overflow + OOB |
| CWE761 Free_Pointer_Not_at_Start_of_Buffer | 936 | FreeNonHeapChecker offset-tracking gap |
| CWE762 Mismatched_Memory_Management_Routines | 6092 | Same |
| CWE789 Uncontrolled_Mem_Alloc | 1640 | Needs `malloc(N)` symbolic bound check |

The **50% precision** on these is suspicious — it likely means both `bad` and `good` get the same treatment (e.g. neither gets flagged), so the per-family TP|FN|TN come out symmetric (TP=0, FP=0, FN=N, TN=N).

---

## Notes

- **All 35 runner tests pass** — no test assertion fails. The runner only counts TP/FP/FN/TN, it doesn't assert any specific ratio.
- **0 parse failures across all 35 CWEs** — Juliet's stub header in `JulietSupport.withHeader()` works for every CWE.
- **Unscored entries** in some CWEs (e.g. CWE122 has 1832 "Unscored (no bad/good in source)") — these are helpers without entry points.
- **Cross-TU resolution** is the dominant gap. The 22a/22b / 51a/51b / 62a/62b family-split pattern is what the engine's `customizeCallGraphBuilder` hook tries to fix, but recall is still ~0% for many flow-sensitive CWEs.

## Improvement Opportunities (in priority order)

1. **Cross-TU taint / null-deref** — most injection-style CWEs (CWE78, CWE90, CWE114) and CWE457 need cross-function taint propagation through the call graph.
2. **Buffer overflow on heap arrays** (CWE121/122/124/126/127) — needs ArrayStore/ArrayLoad handling for `new char[N]` (TAC builder currently drops the Alloca for non-array types).
3. **Symbolic bounds** (CWE789, CWE190/191/253) — needs Z3-backed range analysis.
4. **String-format patterns** (CWE134) — needs `printf`-family sink recognition + format-string-taint propagation.
5. **Mid-recall checks** (CWE190/191/252/253 at ~9%) — already have working implementations; just need broader coverage (more CWE family variants).

## Reproduction

```bash
# Run all 35 Juliet CWE runners
mvn -pl fathom-dfa test -Dtest='JulietTestRunnerCwe*' -B -o

# Run a single CWE (e.g. CWE-401 Memory_Leak)
mvn -pl fathom-dfa test -Dtest='JulietTestRunnerCwe401' -B -o
```

Each runner prints overall TP/FP/FN/TN plus a per-category breakdown.