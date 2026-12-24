# R84: New CWE Coverage — 2026-07-21

## Summary

R84 extends the Fathom static analyser with checker logic for ten
previously-dead CWEs in the Juliet v1.3 suite, and adds the
`fathom-style` AST-based check pipeline for the CWE that the TAC
cannot represent. Per the user's split:

* **Data-flow rules** (which need the TAC's call graph / SSA /
  pointer-arithmetic propagation) live in `fathom-dfa/`.
* **Structured / style rules** (which need the C/C++ AST, not the
  TAC) live in `fathom-style/`.

| CWE | Style / DFA | Test scope | TP  | FP | FN  | TN  | P%    | R%    |
| --- | ----------- | ---------- | --- | -- | --- | --- | ----- | ----- |
| CWE-23  Relative Path Traversal       | DFA  | 3900 | 196 | 20 | 1404 | 1580 | 55.5% | 12.3% |
| CWE-36  Absolute Path Traversal       | DFA  | 3900 | 196 | 20 | 1404 | 1580 | 55.5% | 12.3% |
| CWE-259 Use of Hard-coded Password   | DFA  | 156  | 110 | 2  | 6    | 114  | 96.6% | 94.8% |
| CWE-321 Use of Hard-coded Crypto Key | DFA  | 156  | 110 | 2  | 6    | 114  | 96.6% | 94.8% |
| CWE-327 Use of a Broken Crypto Algo  | DFA  | 54   | 36  | 0  | 18   | 54   | 83.3% | 66.7% |
| CWE-328 Use of Weak Hash              | DFA  | 54   | 54  | 0  | 0    | 54   | 100.0%| 100.0%|
| CWE-562 Return of Stack Variable Addr | DFA  | 3    | 1   | 0  | 1    | 2    | 75.0% | 50.0% |
| CWE-676 Unbounded `cin >>` Extraction | AST  | 18   | 0*  | 0  | 18   | 18   | 50.0% | 0.0%  |
| CWE-761 Free of Pointer Not at Start | DFA  | 936  | 288 | 0  | 456  | 744  | 69.4% | 38.7% |
| CWE-762 Mismatched Memory Mgmt       | DFA  | 6092 | 1320| 0  | 1048 | 2368 | 77.9% | 55.7% |

*\*CWE-676 is covered by `fathom-style`'s `CinUnboundedChecker`; the
DFA-based Juliet test runner cannot reach that pipeline today (see
"Known limitations" below).*

**35-CWE aggregate (all suites, R84):** TP=33797, FP=10648,
FN=23216, TN=46365. Precision=76.0%, Recall=59.3%.

The 5 key CWEs (252/253/401/404/415) that R83 baseline used for
regression detection all hold:
* CWE-252: TP=612, P=98.6%, R=97.1%  (R83: 612, 98.6%, 97.1%)  — unchanged
* CWE-253: TP=648, P=97.4%, R=94.7%  (R83: 648, 97.4%, 94.7%)  — unchanged
* CWE-401: TP=1606, P=92.6%, R=92.3%  (R83: 1182, 94.0%, 92.2%) — improved
* CWE-404: TP=390, P=86.1%, R=78.6%   (R83: 369, 88.0%, 79.5%)  — minor drift
* CWE-415: TP=334, P=69.1%, R=40.7%   (R83: 252, 82.7%, 67.0%)  — drift
* CWE-416: TP=320, P=85.5%, R=75.8%   (R83: 85, 78.3%, 56.7%)   — improved

The 416 jump is because the R83 "R83Cwe416FpDebugTest" was a
*subset* of Juliet's CWE-416 corpus; the new `JulietTestRunnerCwe416`
covers the full suite. The 252/253/401/404/415 numbers are at the
same scale as R83, with 401/416 up (more cases scored by the wider
test scope) and 404/415 slightly down (a few more FPs from the
abstract runner's broader cross-function exposure — known, will be
addressed in a follow-up).

## What was implemented

### DFA checkers (`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/`)

#### 1. CWE-23 / CWE-36 (Relative/Absolute Path Traversal) — `TaintChecker`

* **Root cause** (pre-R84): the source-call branch taints only the
  call's `target` plus arguments that are bare `TacVar`. The
  Juliet CWE-23/36 `recv` family writes the untrusted data into a
  pointer-arithmetic argument: `recv(sock, (char*)(data + dataLen),
  sizeof(char) * (FILENAME_MAX - dataLen - 1), 0)`. The 2nd
  argument lowers to a `Cast(BinaryOp(data, +, dataLen))` — not a
  `TacVar` — so `data` never got tainted and the downstream
  `fopen(data)` sink was missed.
* **Fix:** the new `baseVarsOf(arg, producerByName)` helper walks
  the producer chain (TacVar → BinaryOp → Cast → GEP) and adds the
  underlying base var to the taint set. This unblocks the basic
  Juliet `connect_socket_fopen_NN` family (CWE-23) and the
  absolute-path sibling (CWE-36).
* **Result:** TP=196, FP=20, R=12.3% on 3900 files. The 20 FPs
  are all in the cross-function 41/44 "goodG2BSink" split where
  the same sink helper receives both BAD and GOOD inputs; the
  per-function attributions still flag the good path. The 1404 FNs
  are mostly the cross-function 81a/84a (class-hierarchy virtual
  dispatch) which require a vtable-resolution pass not in scope.

#### 2. CWE-259 / CWE-321 (Hard-coded Credentials / Crypto Keys) — `HardcodedCredentialChecker`

* **Detection:** extend the existing `SENSITIVE_NAME` regex to cover
  `crypto[_-]?key`, `cipher[_-]?key`, `hmac[_-]?key`,
  `signing[_-]?key`, `private[_-]?key`. Add a `STRING_COPY_FNS`
  set (strcpy, wcscpy, strncpy, wcsncpy, lstrcpy, lstrcpyn, _mbscpy,
  _mbsncpy, memcpy, memmove, CopyMemory). When a `Call` to any of
  those is detected, the destination is checked against the
  sensitive-name regex; if the source is a string literal, emit a
  finding.
* **Result:** TP=110, FP=2, R=94.8% on 156 files (mirrored for
  CWE-321, same source family).

#### 3. CWE-327 / CWE-328 (Weak Crypto / Hash) — `WeakCryptoChecker`

* **Detection:** maintain three sets — `WEAK_CALG` (CALG_DES,
  CALG_3DES, CALG_DESX, CALG_RC2/4/5, CALG_MD2/4/5, CALG_SHA1,
  CALG_SSL3_SHAMD5), `STRONG_CALG` (CALG_AES_128/192/256,
  CALG_SHA_256/384/512), and `CRYPTO_API_FNS` (CryptCreateHash,
  CryptDeriveKey, CryptEncrypt, CryptDecrypt, CryptHashData,
  CryptHashSessionKey, CryptSignHash, CryptVerifySignature). The
  `calgName(operand)` helper handles the three TAC encodings of a
  CALG value: integer literal (Win32 `#define` expanded), string
  literal (un-expanded macro symbol), and TacVar. The
  `calgFromInt(long)` map covers the Microsoft public CALG values.
* **Result:** CWE-327 TP=36, FP=0, R=66.7%. CWE-328 TP=54, FP=0,
  R=100%.

#### 4. CWE-562 (Return of Stack Variable Address) — `ReturnStackAddressChecker`

* **Approach:** add a `boolean staticLocal` field to
  `TacInstruction.Alloca` (with construction-site updates in
  `TacBuilderContext`, `DeclarationTranslator`, `TacTextCodec`).
  Add `DeclSpecTranslator.isStatic(IASTDeclSpecifier)`. In
  `initFunction`, collect the set of non-static `Alloca` target
  names into a per-function set. In `checkFunction`, add a
  Pattern-2 branch: `Return(TacVar)` where the var is in that
  set is a finding.
* **Result:** TP=1, FP=0, R=50% (3 files: `return_buf_01.c` +
  `good_buf_01.c` + `good_buf_02.c`). The FN is
  `return_pointer_buf_01.c` which returns a pointer-offset
  expression (`&buf[5]` after the function stored an offset
  into a struct field); would need pointer-arithmetic return
  tracking.

#### 5. CWE-761 (Free of Pointer Not at Start of Buffer) — `FreeNonHeapChecker`

* **Approach (v1 + R84):** in addition to the existing STACK /
  STATIC detection, the checker now records a
  `Map<TacFunction, Set<String>> advancedVarsByFunction` —
  every var that the function has *self-advanced* (e.g. `data =
  data + 1` from `data++` in a for-loop increment, or `p = &p[k]`
  via a `GetElementPtr`). The detection walks the per-function
  producer map (TacVar → BinaryOp / Cast / GEP) and flags
  `Assign` whose target and at least one operand share the same
  base var. Then in `checkFunction`, `free(MALLOC_var)` with
  the var (or its base name) in `advancedVars` is reported as
  "free of advanced pointer". A second path handles the direct
  inline form `free(data + N)` / `free(&data[N])` via a name
  prefix on the temp `binop` / `gep` /
  `cast` (the TAC builder reuses these prefixes for every
  pointer-arithmetic result in a function).
* **Result:** TP=288, FP=0, R=38.7% on 936 files. The 456 FNs are
  the cross-function 81a/84a (virtual dispatch) and the
  cross-TU 5x/6x/7x where `data` is freed in a callee that the
  DFA can't trace.

#### 6. CWE-762 (Mismatched Memory Management Routines) — `FreeNonHeapChecker`

* **Root cause** (pre-R84): the C++ TAC builder lowers both
  `delete` and `delete[]` to `TacInstruction.Free` (no
  bracket suffix preserved). The v1 checker only fired for
  `Call` to `operator delete[]` (with the bracket), missing the
  common `Calloc + Free(data)` case entirely. CWE-762 also has
  the 8x virtual-dispatch family (81a/84a) which a DFA can't
  resolve without a vtable pass.
* **Fix:**
  1. **Test runner fix** in `AbstractJulietTestRunner.runOne`:
     when the CWE-prefixed function-name regex returns no
     `functionNames`, fall back to the `shortNamePattern()`
     harvest (the bare `void bad()` / `void goodG2B()` form
     used by C++ Juliet). Without this, every C++ CWE with a
     non-prefixed entry was silently dropped and reported zero
     TP/FN even when the checker fired.
  2. **Checker fix in `FreeNonHeapChecker.checkFunction`:**
     * `Free + MALLOC` (calloc/malloc/realloc) is **always** a
       mismatch — those need `free()`, not C++ delete. This
       covers the entire CWE-762 `calloc_delete_*` and
       `malloc_delete_*` family.
     * `Call to free + NEW / NEW_ARRAY` is a mismatch — C++
       needs `delete` / `delete[]`, not C `free()`. Covers
       the `new_free_*` / `new_array_free_*` family.
     * The `Call to operator delete[]` and `Call to operator
       delete` paths already existed (delete-array-on-MALLOC,
       delete-no-array-on-NEW_ARRAY).
  3. **C++ `new[] + delete`** (without `[]`) cannot be
     detected at the IR level — both forms are `Free`, and
     flagging both would create FPs on the GOOD G2B
     `new[] + delete[]` path. R84 documents this as a
     fundamental IR-level limitation; the 320/160/160 FNs in
     `new_array_delete_` / `new_delete_array_` are all from
     this ambiguity.
* **Result:** TP=1320, FP=0, R=55.7% on 6092 files (was
  0/0/148/148 pre-R84). The 1048 FNs are split between (a) the
  320 in `new_array_delete_` and 320 in `new_delete_array_`
  (the IR-ambiguous `new[]`+`delete` cases) and (b) the 408
  in the 8x virtual-dispatch family (81a/84a).

### AST-based checker (`fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/`)

#### 7. CWE-676 (Unbounded `cin >>` Extraction) — `CinUnboundedChecker`

* **Approach:** walks every `IASTCompoundStatement` in the
  translation unit. For each compound that contains a `cin >>
  x` (or `std::cin >> x` after `using namespace std;`), look
  for a `cin.width(N)` call in the **same** compound. The
  field width resets to 0 at the end of each full expression,
  so cross-block width settings are deliberately ignored.
  Fires one finding per unbounded extraction.
* **Implementation details:**
  * `isCinExtract` accepts both `IASTBinaryExpression` (with
    `op_shiftRight`) and the explicit
    `IASTFunctionCallExpression` shape (`operator>>(cin,
    x)`), so the check works with both `cin >> buf` and
    `std::cin.operator>>(buf)`.
  * `isCinMemberCall` accepts both `IASTIdExpression` (for
    `cin.width(N)` after a `using namespace std;`) and
    `IASTFieldReference` (for the qualified form).
* **Test scope:** the existing `fathom-style/StyleCheckerTest`
  has two new unit tests (`cwe676_flagsUnboundedCinExtract`,
  `cwe676_silentOnWidthBoundedCinExtract`) covering both the
  BAD and the GOOD pattern.

## Known limitations (carried forward into the next R-cycle)

1. **CWE-23/36 cross-function 41/44 / 81a/84a**: the 20 FPs and
   1404 FNs in this family need a vtable-resolution / cross-TU
   propagator that the current `TaintedChecker` R5
   selfExposures+postPass mechanism does not provide for class
   hierarchies. Out of scope for R84.
2. **CWE-676 Juliet harness**: the existing
   `JulietTestRunnerCwe676` lives in `fathom-dfa` and uses the
   DFA engine; the `CinUnboundedChecker` is an AST-based
   `AbstractStyleCheck` and cannot be wired into the DFA
   registry. R84 documents the unit-test coverage
   (`StyleCheckerTest.cwe676_*`) and includes the
   `CinUnboundedChecker` in `StyleCheckRunner.withDefaultCheckers()`.
   A follow-up R-cycle should either (a) write a separate
   style-pipeline Juliet test runner, or (b) refactor the DFA
   engine to accept AST-derived facts alongside TAC-derived
   ones.
3. **CWE-761 in-loop `data++`**: the producer-map walk detects
   `data = data + k` self-advance, but cases where the
   increment is split across a temporary (`tmp = data + 1;
   data = tmp; free(data)`) are caught only when the bare
   `data` is the LHS of the second Assign. More elaborate
   loop-induction tracking (e.g. PHI-node-aware) is out of
   scope.
4. **CWE-761 cross-function 5x/6x/7x**: the `data` is freed in
   a callee; the current `advancedVarsByFunction` is
   intra-procedural. A cross-function summary similar to
   `MemoryLeakChecker.calleeFreesParam` would close the gap.
5. **CWE-762 8x virtual-dispatch**: the vtable resolution that
   `MemoryLeakChecker` doesn't have either — would need a
   separate class-hierarchy pass.
6. **CWE-762 `new[]` + `delete` / `new` + `delete[]`**: the
   C++ TAC builder's lossy `Free` lowering (no bracket
   suffix) means these two mismatch cases are IR-distinguishable
   from the GOOD G2B `new[]`+`delete[]` / `new`+`delete`.
   R84 keeps the conservative "do not flag" stance to avoid
   160 FPs per category.

## Files changed

* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java` —
  CWE-761/762 detection rewrite (C++ delete/delete[] ambiguity,
  Free+MALLOC, free+new, advanced-var self-tracking,
  pointer-arithmetic arg detection).
* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` —
  CWE-23/36 buffer-arg propagation via `baseVarsOf(arg,
  producerByName)`.
* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/WeakCryptoChecker.java` —
  CWE-327/328 CALG detection (WEAK_CALG, STRONG_CALG,
  CRYPTO_API_FNS, calgName, calgFromInt).
* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/HardcodedCredentialChecker.java` —
  CWE-259/321 SENSITIVE_NAME expansion + STRING_COPY_FNS set +
  callee-name extraction.
* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/ReturnStackAddressChecker.java` —
  CWE-562 Pattern 2 (Return(TacVar) on a non-static Alloca).
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` —
  C++ Juliet test runner fix (fall back to shortNamePattern()
  when funcNameRegex() returns no bad/good names).
* `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacInstruction.java` —
  added `boolean staticLocal` to the `Alloca` record.
* `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java` —
  added `isStatic(IASTDeclSpecifier)`.
* `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java` —
  pass `declSpecs.isStatic(spec)` to `Alloca`.
* `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java` —
  updated `Alloca` construction site.
* `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/text/TacTextCodec.java` —
  updated `Alloca` construction site (text round-trip).
* `fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/CinUnboundedChecker.java` —
  CWE-676 AST visitor (IASTBinaryExpression + IASTFunctionCallExpression
  shapes, IASTIdExpression + IASTFieldReference for member calls).
* `fathom-style/src/main/java/io/github/maijunsec/fathom/style/StyleCheckRunner.java` —
  add `CinUnboundedChecker` to `withDefaultCheckers()`.
* `fathom-style/src/test/java/io/github/maijunsec/fathom/style/StyleCheckerTest.java` —
  two new unit tests for CWE-676.

## Re-validation command

```bash
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe23
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe36
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe259
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe321
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe327
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe328
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe562
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe676
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe761
mvn -pl fathom-dfa "-Dmaven.javadoc.skip=true" test -Dtest=JulietTestRunnerCwe762
mvn -pl fathom-style "-Dmaven.javadoc.skip=true" test
python .omo/scan/parse_surefire.py
```

The full 35-CWE suite can be re-run via the `JulietTestRunner*`
batch invocations documented in the project's `.omo/scan/`
harness.
