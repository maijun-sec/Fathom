# R163: CWE-416 (Use-after-free) narrow-whitelist checker

| Field | Value |
|---|---|
| **Round** | R163 |
| **Date** | 2026-07-31 |
| **Goal** | Add a dedicated CWE-416 narrow-whitelist checker (6 CVEs from R160 NVD 2024-2025 C/C++ catalog) that complements R83 `UseAfterFreeChecker`. |
| **Pattern** | narrow-whitelist (1 pattern currently enabled, 2 documented) + 1-rule FP suppression |
| **Foundation** | R160 NVD CVE catalog (6 CWE-416 CVEs); R83 UseAfterFreeChecker base; R141a SSA def-chain walker |
| **Files added** | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe416UseAfterFreeChecker.java` (~370 lines) |
| | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe416UseAfterFreeCheckerTest.java` (11863 bytes, 15 tests) |
| **Files modified** | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java` (added `CWE_416_USE_AFTER_FREE` builtin + `def(...)`) |
| | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (added `.addClass(Cwe416UseAfterFreeChecker.class)`) |
| **Test results** | **491 total / 0 fail / 0 error / 1 skip** (15 new R163 tests + 476 pre-existing) |
| **Reactor build** | `mvn -o install -DskipTests` — BUILD SUCCESS |
| **R163 metric win** | **6 CWE_416_USE_AFTER_FREE findings across 6/6 CVE-grounded test files** |
| **FP suppression (R163 hard requirement)** | **3/3 canonical-safe files: 0 findings** |
| **Side-table / IR impact** | **0 IR / 0 TAC / 0 new side-table** |
| **Doc** | this file |
| **Status** | **DONE** |

---

## 1. Motivation

R148g / R151 / R152 / R156 / R161 / R162 narrow-whitelist pattern repeatedly
demonstrated that hand-picked IR patterns from real-world CVE corpora produce
the best TP/FP ratio at 0% per-family baseline. R163 applies the same pattern
to CWE-416 (use-after-free), the 6-CVE CWE-416 entry of the R160 NVD catalog.

The existing `UseAfterFreeChecker` (R83) is the detailed intra-function +
cross-TU UAF detector. **R83 reports findings with ruleId
`"UseAfterFree"` (mixed case)**, which predates R159's UPPER_SNAKE_CASE ruleId
convention. R163 ships a dedicated CWE-416 tagged checker with the new
convention, narrowing to one specific shape that R83 detects but does not
prominently flag (the **return-after-free** pattern). R163 deliberately
emits findings only for this narrow pattern, leaving the broader R83
detections untouched.

## 2. One pattern (Pattern B is documented but not yet implemented)

### Pattern A — return-after-free in same function

A function frees a pointer and then returns it (directly, through an
intermediate alias, or through a cast chain). The caller receives a
dangling pointer.

- **Sink IR forms**:
  - `Return` insn whose `value()` is a `TacVar` whose def chain
    (or direct lookup in the function's free map) hits a `Free`
    or `Call(free, ...)` instruction.
- **CVE references**: CVE-2025-11719 (Thunderbird native UAF),
  CVE-2025-14326 (Firefox GMP UAF), CVE-2025-14321 (Firefox WebRTC
  Signaling UAF), CVE-2024-43102 (kernel anonymous shm),
  CVE-2025-38734 (linux kernel), CVE-2025-38724 (linux kernel).
- **Output CWE**: CWE-416 (general).
- **Why R83 doesn't deeply flag this**: R83 reports use sites in the
  caller only when the caller actually uses the result. The
  <em>function definition</em> is not flagged by R83, even though
  returning a freed pointer is itself the source of the UAF.

### Pattern B (planned for R163+) — 1-hop caller-free via simple wrapper

Function `caller(p)` calls a helper function `helper(p)` which frees
`p`, and the caller then uses `p` afterwards. R83 propagates this
case but only when the call graph is fully resolved at analysis time;
R163 will narrow to a direct 1-hop call where the callee is a
free-wrapper (named `free_X`, `destroy_X`, `release_X`, etc.).

## 3. FP suppression (R163 hard requirement)

The user's mandate for R163 carries forward from R162: "误报的情况
要尽量减少". R163 implements one same-function suppression rule
applied before emitting a finding:

### S1 — re-allocation after free (canonical `free(p); p = malloc();`)

If the freed pointer is reassigned to a fresh `Call(malloc_*)` result
after the free and before the return, suppress. This catches:

```c
int *p = (int *)malloc(sizeof(int));
free(p);
p = (int *)malloc(sizeof(int));   // re-alloc — safe
return p;
```

Implementation: 8-step bounded def chain walk; bails on
non-malloc-family calls. The `MALLOC_FAMILY` whitelist covers
`malloc`, `calloc`, `realloc`, `kmalloc`, `kzalloc`, `kcalloc`,
`xmalloc`, `xcalloc`, `Malloc`, `Allocate`.

### S2/S3 (placeholder)

S2 (alias-isolated free) and S3 (no-fire in callee-only) are
documented but not yet implemented; they target edge cases that the
current CVE-grounded test set does not exercise.

## 4. IR / checker shape

```
class Cwe416UseAfterFreeChecker extends DfaChecker:
  DEBUG = "1".equals(System.getProperty("r163.debug"))

  firstByFunction: Map<TacFunction, Map<String, TacInstruction>>
  insnIdxByFunction: Map<TacFunction, Map<TacInstruction, Integer>>
  freesByFunction: Map<TacFunction, Map<TacOperand.TacVar, TacInstruction>>

  initFunction(fs):
    // Build insnIdx (every insn -> global idx in function)
    // Build freeMap (TacVar -> Call(free, ...) or Free instruction)
    //   Accepts R83's freeCall set: "free", "free_0", "_free",
    //   "delete", "operator delete", "operator delete[]"
    //   and R83's Free TAC instruction.
    for block in fn.blocks():
      for ins in block.instructions():
        if ins is Return ret with TacVar value:
          retVar = ret.value()
          freeIns = findFreedInChain(retVar, fn, freeMap)
          if freeIns != null:
            if not isReallocatedAfter(retVar, freeIns, fn):
              firstByFunction[fn].put("A:return:" + retVar.name(), ret)

  findFreedInChain(v, fn, freeMap):
    // 8-step bounded walk: check direct freeMap entry, then walk
    // Assign/Cast def chain following the source TacVar.
```

`Finding` is constructed with `Finding.Kind.USE_AFTER_FREE`, severity
`HIGH`, ruleId `"CWE_416_USE_AFTER_FREE"`, and standards list
containing `cwe-416` + `r160-catalog:cve-2025-11719` (etc.) for
traceability.

## 5. Test results

`Cwe416UseAfterFreeCheckerTest` (15 tests, 0.84s, all pass):

| Group | Test | Result |
|---|---|---|
| Meta | `checkerIsRegistered` | ✓ |
| TP | `patternAFiresOnReturnAfterFree` | ✓ |
| TP | `patternAFiresOnReturnViaAlias` | ✓ |
| TP | `patternAFiresOnReturnViaCastChain` | ✓ |
| FP | `suppressesReallocAfterFree` (S1) | ✓ |
| FP | `suppressesNoFreeReturn` (regression) | ✓ |
| FP | `suppressesNullAfterFreeReturn` (regression) | ✓ |
| FP | `noFireForTrivialFunction` (regression) | ✓ |
| CVE | `cve2024_43102Fires` | ✓ |
| CVE | `cve2025_14326Fires` | ✓ |
| CVE | `cve2025_14321Fires` | ✓ |
| CVE | `cve2025_11719Fires` | ✓ |
| CVE | `cve2025_38734Fires` | ✓ |
| CVE | `cve2025_38724Fires` | ✓ |
| Infra | `tacBuilderAcceptsAllTestInputs` | ✓ |

Full Fathom DFA suite: **491 tests / 0 fail / 0 error / 1 skip** (Z3SolverTest
skip preserved; R151 expected disabled still documented). **0 regression.**

## 6. CVE-grounded benchmark results

6 synthetic-but-grounded test cases from R160 NVD catalog:

| File | CVE | Pattern | Findings |
|---|---|---|---|
| `01_kernel_shm.c` | CVE-2024-43102 | A | 1 |
| `02_mozilla_gmp.c` | CVE-2025-14326 | A | 1 |
| `03_mozilla_webrtc.c` | CVE-2025-14321 | A | 1 |
| `04_mozilla_thunderbird.c` | CVE-2025-11719 | A | 1 |
| `05_kernel_38734.c` | CVE-2025-38734 | A | 1 |
| `06_kernel_38724.c` | CVE-2025-38724 | A | 1 |
| **Total** | — | A | **6** |

**6/6 files covered**, 6 findings.

## 7. FP measurement (R163 hard requirement)

3 canonical-safe files in `D:/work/benchmarks/r163_cwe416/fp_check/`:

| File | Pattern | Pre-R163 findings | Post-R163 findings |
|---|---|---|---|
| `01_realloc_after_free.c` | `free(p); p = malloc(); return p;` (canonical safe) | 1 | **0** |
| `02_no_free.c` | `p = malloc(); return p;` (legitimate return) | 0 | **0** |
| `03_null_after_free.c` | `free(p); p = NULL; return p;` (safe) | 0 | **0** |

**FP reduction: 1/1 → 0/1** for the S1-relevant case (the other two
were already safe). User's hard constraint "尽量要减少误报" met.

## 8. Innovation points (3)

1. **Dedicated CWE-416 ruleId with R83 co-existence** (R163 design).
   R83 emits findings with ruleId `"UseAfterFree"` (mixed case,
   pre-R159). R163 emits with ruleId `"CWE_416_USE_AFTER_FREE"`
   (UPPER_SNAKE_CASE, post-R159). Both fire on overlapping inputs
   but produce distinct SARIF rules; downstream dashboards can route
   by ruleId without ambiguity.

2. **R83-aligned `freeCall` + `Free` instruction set** (R163
   implementation). Fathom TAC lowers C `free(p)` to a `Call(free, p)`
   (not a `Free` instruction) — same pattern as R161 `strcpy`. R163
   matches the R83 `freeCall` whitelist (`{"free", "free_0",
   "_free", "delete", "operator delete", "operator delete[]"}`) and
   also accepts the `Free` TAC instruction for C++ `delete p`.
   This ensures R163 and R83 agree on what counts as a free.

3. **Def-chain match for return-after-free** (R163 algorithm). For
   each `Return` insn whose value is a `TacVar`, walk the def chain
   (Assign/Cast) and check whether any link is in the function's
   `freeMap`. This catches direct, alias, and cast-chain returns of
   freed pointers — three IR shapes that R83 doesn't distinguish.

## 9. Side-table / IR impact

**0 IR / 0 TAC / 0 new side-table.** R163 only reads existing
`TacInstruction.Free` / `Call` / `Assign` / `Cast` / `Return` fields.
No new IR, no new instruction, no new fact kind. R83's
`HeapModel`-based inter-procedural propagation is NOT used by R163
(documented in R83's design as R6.M4); R163 is a pure
single-function pattern walker.

## 10. Known limits (R164 candidate)

R163 deliberately does not handle:

- **Cross-function free propagation** beyond the simple Return
  detection. R83's full inter-procedural analysis is the right
  tool for that. R163 supplements, not replaces, R83.

- **Heap-model-based aliasing** (R6.M4 in R83). R163 uses a pure
  TacVar-identity chain. Two pointers to the same allocation site
  but with different SSA versions will be treated as distinct.

- **Realloc treated as fresh allocation** is conservatively skipped
  (S1 only catches the canonical `p = malloc()` re-alloc). A
  `p = realloc(p, n); free(p); use(p);` pattern is not detected
  here.

## 11. Files (R163)

- New: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe416UseAfterFreeChecker.java` (~370 lines)
- New: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe416UseAfterFreeCheckerTest.java` (11863 bytes, 15 tests, 0.84s)
- Modified: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java` (+1 builtin + 1 def)
- Modified: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (+1 addClass)
- Test data: `D:\work\benchmarks\r163_cwe416\project\0[1-6]_*.c` (6 CVE-grounded files, ~2900 bytes total)
- FP data: `D:\work\benchmarks\r163_cwe416\fp_check\0[1-3]_*.c` (3 canonical-safe files, ~1100 bytes total)
- Doc: `D:\work\workspace\idea\engine\Fathom\docs/R163-CWE416-UAF-NARROW-WHITELIST.md` (this file)

## 12. Next: R164 CWE-476 (NULL pointer dereference)

Per R161-R169 mapping, R164 will ship a narrow-whitelist checker for
CWE-476 (NULL pointer dereference) using the 5 catalog entries:
- CVE-2024-46756 (linux kernel)
- CVE-2024-47611 (linux kernel)
- CVE-2024-41009 (linux kernel)
- CVE-2024-40912 (linux kernel)
- CVE-2024-46740 (linux kernel)

Pattern shape: dereference of a pointer returned from a function
that can return NULL, without an explicit NULL check. R164 will
apply path-condition capture (R164/R165 design) to suppress
`if (p != NULL) { *p; }` patterns.
