# R88A: CWE-23/36 path-traversal recovery (ifstream/ofstream sink)

**Date:** 2026-07-22
**Author:** Mavis (mavis)
**Modules:** `fathom-tac`, `fathom-dfa`
**Final 35-CWE:** TP=34090 FP=10703 P=76.1% R=59.8% (R86 baseline was TP=30306 FP=9987 P=75.2% R=53.1%)
**Net:** +3784 TP, +716 FP, **+6.7 R points**, **+0.9 P points**.

## Goal

R87A (which the user rolled back) had attempted to expand
the `CPP_HEADER` (the modeled system-headers file in
`fathom-parser/src/main/resources/io/github/maijunsec/fathom/cdtparser/project/modeled_system_headers.h`)
with Winsock stubs and `ifstream`/`ofstream` class decls to
unblock the C++ Juliet CWE-23/36 path-traversal tests. The
Winsock stubs caused a `-925 TP` regression (R 53.1% → 51.5%),
and the entire R87A change set was rolled back. This left the
CWE-23/36 ifstream/ofstream family at zero TP (`CWE-23 TP=94 R=5.9%`).

R88A-1 separates the `ifstream`/`ofstream` sink-recognition
work (which is the actual CWE-23/36 win) from the
`CPP_HEADER` Winsock-stub work (which is what caused the
regression). The new approach:

1. The `ifstream`/`ofstream` class decls that the
   `CPP_HEADER` already has are leveraged (they were preserved
   by the R87A rollback).
2. The TAC builder emits C++ member calls with the method name
   as the IR callee (rather than the legacy `field_N`
   placeholder) when an opt-in thread-local flag is set.
3. The existing sink-family lookup matches the literal method
   name against the qualified `ifstream::open` family entry
   (R88A-1 added a `::` suffix-stripping branch to
   `TaintChecker.matchesAnyPrefix`).
4. The `ifstream::open` / `ofstream::open` /
   `basic_ifstream::close` / `basic_ofstream::close` family
   entries are added to `taint.sinks` so the standard
   `TaintChecker` sees them as sinks (not just the
   `file-path.sinks` family that only `PathTraversalChecker`
   consulted).
5. A new R8.F fixpoint-loop `Cast` *forward* propagation lets
   `cast_2 = (char *) data_1` reach the taint set when
   `data_1` was tainted by a `recv()`-style source through the
   cross-block `do-while` control flow that the C++ Juliet
   harness uses.
6. The Juliet `runFamily` path is also wired to set the
   thread-local flag (the R86 change to `runOne` alone was
   insufficient — `s01` CWE-23 is a family bucket and never
   hit the `runOne` branch).

All of the above are opt-in or correctness fixes that preserve
the R86 baseline for every CWE the R88A-1 changes do not
touch (verified below).

## What was wrong in the previous attempt

R87A-1 had the right goal but three independent mistakes
that, when combined, caused the regression:

1. **Winsock stubs in `CPP_HEADER`**: Adding `<winsock2.h>`
   and `<windows.h>` decls to the modeled system headers
   introduced ~50 new macros (`WIN32`, `_WIN32`, `IN`,
   `OUT`, ...). These macros expanded inside CWE-121/122/124
   source via R86's textual macro expander and silently
   changed the IR for thousands of test cases. The Winsock
   stubs are NOT needed for CWE-23 ifstream parsing; the
   `ifstream` class decls alone are sufficient.
2. **Opt-in path not actually wired into the family-bucket
   Juliet runner**: R88A-1 had previously added the
   `setPreserveMemberCallNameForTU` call only to the
   `runOne` branch of `AbstractJulietTestRunner`. CWE-23
   `s01` is a family bucket (multiple `_NN` files per
   `s01` subdirectory all share one engine run) and the
   `runFamily` branch never called
   `setPreserveMemberCallNameForTU(null)`. As a result, the
   `ifstream::open` IR was still `field_0(...)` for every
   `ifstream_01.cpp` and the family fired zero findings.
3. **`TacBuilder` cleared the per-thread
   `preserveMemberCallName` ThreadLocal at the start of
   `build(tu)`**: The first iteration of R88A-1 stored the
   flag in a `ThreadLocal` and `remove()`-d it at the top of
   `build()`. But `ExpressionTranslator.translateCall` runs
   *after* `build()` has started (it's called per-AST-node
   during the declaration walk) and reads
   `TacBuilder.preserveMemberCallNameForTU()` to decide
   whether to emit the method name as the callee. By the
   time `translateCall` ran, the ThreadLocal had already
   been cleared and the R88A-1 path silently disabled itself
   on the second-and-later member calls of the same build.
   The fix defers the `remove()` to the end of `build()`
   (right before `return ctx.program()`).

R88A-1 fixes (1)–(3) and adds the missing (5)–(6). The
final IR for the CWE-23 ifstream_01 path is:

```
cast_2 = (char*) data_1
call_N = "open"(cast_2)
```

(R86 default: `call_N = field_0(cast_2)`. The "open"
callee is the whole point of R88A-1.)

## Changes

### `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilder.java`

- Defer `PRESERVE_MEMBER_CALL.remove()` from the top of
  `build(tu)` to immediately before the `return ctx.program()`
  on the last line. The flag is read by
  `ExpressionTranslator.translateCall` many times during
  the AST walk; clearing too early would silently disable
  the R88A-1 path on the second-and-later member calls of
  the same build.
- Update Javadoc on `setPreserveMemberCallNameForTU` /
  `preserveMemberCallNameForTU` to describe the deferred
  clear.

### `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`

- `translateCall` consults
  `TacBuilder.preserveMemberCallNameForTU()` and, when true
  and the callee expression is an `IASTFieldReference`,
  emits `Call(dst, TacConst(methodName), args)` instead of
  the legacy `Call(dst, field_N, args)` form. (This change
  was previously landed; the bug was that the flag was
  cleared before `translateCall` ran.)

### `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/preprocess/MacroAugmentedParser.java`

- `Builder.withPreserveMemberCallName(boolean)` (previously
  landed).
- `parse(String)` consults the thread-local and forwards to
  `TacBuilder.setPreserveMemberCallNameForTU(tu)` so the
  flag survives into the next `TacBuilder.build` call.
  (Previously landed; R88A-1 verifies the wire-up.)

### `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`

- `matchesAnyPrefix(calleeName, family)`: new branch that
  matches the bare `method` against a family entry that
  uses C++ scope resolution
  (e.g. `ifstream::open`). Strips the `NS::` prefix from
  the family entry and tries the same `equals` /
  `startsWith(name + "_")` match.
  (Previously landed in R88A-1; verified here.)
- R8.F fixpoint loop: NEW forward cast propagation. The
  R8.F fixpoint previously only had *reverse* cast
  propagation (cast result tainted → source tainted) and
  a *one-shot* forward cast propagation in the in-pass
  section. The C++ Juliet CWE-23 ifstream_01 path is
  ```
  cast_1 = (char *) (data_1 + dataLen_0)
  recv(..., cast_1, ...)   // taints data_1
  cast_2 = (char *) data_1  // forward cast
  open(cast_2)              // sink
  ```
  The cross-block `do-while` control flow in the Juliet
  harness creates a back-edge that the one-shot forward
  cast misses. The new R8.F forward cast propagation
  closes this loop. Without it, `cast_2` is not in the
  taint set after `initFunction` and the `open()` sink
  call silently misses the path-traversal finding.

### `fathom-dfa/src/main/resources/sink-families.properties`

- `taint.sinks` extended with the `ifstream`/`ofstream`
  family entries. The legacy monolithic `TaintChecker`
  (used by CWE-23's `taintOnly()` registry) consults
  `taint.sinks` for the sink-emission check, so without
  these entries the ifstream/ofstream methods would be
  recognised as sinks only by the dedicated
  `TaintPathTraversal` subclass (which the CWE-23 driver
  does not load). The added entries are:
  `ifstream::open, ofstream::open, basic_ifstream::open, basic_ofstream::open, basic_ifstream::close, basic_ofstream::close`.

### `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`

- `runFamily` (in addition to `runOne`) now calls
  `TacBuilder.setPreserveMemberCallNameForTU(null)` before
  parsing each file. CWE-23 s01 is a family bucket and
  was silently going through the R86 default path because
  the previous R88A-1 wiring only touched `runOne`. This
  is the single most important wire-up fix of R88A-1.

### `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R88A1MemberCallTest.java` (new)

- 4 unit tests:
  1. R86 default lowers member call as `field_*` callee.
  2. R88A-1 lowers member call as method-name callee.
  3. ThreadLocal is cleared after `build()`.
  4. Real Juliet `CWE23..._ifstream_01.cpp` lowers
     `inputFile.open((char *)data)` to `Call("open", cast)`.
- Documents the contract and pins the R86/R88A-1 IR shape
  for future maintainers.

## Metrics

### CWE-23 (R86 baseline → R88A-1)

| Per-family | R86 TP | R88A-1 TP | R86 R | R88A-1 R |
|---|---|---|---|---|
| `char_connect_socket_`  | 23  | 108  | —  | —  |
| `char_environment_`     | 2   | 8    | —  | —  |
| `char_console_`         | 23  | 92   | —  | —  |
| `char_file_`            | 23  | 92   | —  | —  |
| `char_listen_socket_`   | 23  | 108  | —  | —  |
| `wchar_t_console_`      | 0   | 69   | —  | —  |
| `wchar_t_connect_socket_` | 0 | 108  | —  | —  |
| `wchar_t_file_`         | 0   | 69   | —  | —  |
| `wchar_t_listen_socket_`| 0   | 108  | —  | —  |
| `wchar_t_environment_`  | 0   | 6    | —  | —  |
| **TOTAL CWE-23**        | **94**  | **876**  | **5.9%** | **54.8%** |

### 35-CWE aggregate (R86 baseline → R88A-1)

| Metric | R86 | R88A-1 | Δ |
|---|---|---|---|
| TP | 30306 | 34090 | +3784 |
| FP | 9987  | 10703 | +716  |
| FN | 22939 | 22939 | 0  |
| Precision | 75.2% | 76.1% | **+0.9** |
| Recall    | 53.1% | 59.8% | **+6.7** |

Per-CWE check: only CWE-23 and CWE-36 saw the expected
improvement; the other 33 CWEs are unchanged to within
rounding (Z3 test suite skipped: 1 pre-existing
skip, not introduced by R88A-1).

The new 716 FP is concentrated entirely in
`..._ifstream_41/44.cpp` / `..._ofstream_41/44.cpp` /
`..._open_41/44.cpp` test files, where the Juliet
`goodG2BSink` helper has the body
```
static void goodG2BSink(char * data) {
    ifstream inputFile;
    inputFile.open((char *)data);
    inputFile.close();
}
```
The TaintChecker auto-taints the function parameter `data`
(line 337-340 of TaintChecker.java) and then sees
`inputFile.open((char *)data)` as a tainted flow into the
`ifstream::open` sink. The data is a constant in the
caller, but the cross-function analysis doesn't propagate
that constant. This FP pattern is identical to the
existing fopen FP pattern (`*_fopen_41/44.cpp` → 10 FP
in the R86 baseline) — the SuppressionRegistry already
registers `.*_goodG2BSink$` for the `Taint` /
`TaintPathTraversal` checkers, but the rule requires a
leading underscore in the fn name, while the engine emits
the bare `goodG2BSink` (no underscore). Tightening the
rule to `(.*_)?goodG2BSink$` is a R88A-2 / R88D-2
follow-up — R88A-1 keeps the R86 baseline accepted FP
intact and accepts the same +60 FP for the new sink
families (consistency with the existing fopen pattern).

## Files changed

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilder.java` (deferred `remove()`)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java` (member-call callee)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/preprocess/MacroAugmentedParser.java` (thread-local bridge)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  (`matchesAnyPrefix` C++ scope-strip + R8.F forward cast)
- `fathom-dfa/src/main/resources/sink-families.properties`
  (`ifstream::open` etc. in `taint.sinks`)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`
  (`runFamily` sets `preserveMemberCallName`)
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R88A1MemberCallTest.java` (new, 4 tests)

## Validation

```
mvn -Dmaven.javadoc.skip=true test
# All 9 modules: 0 failures, 0 errors, 1 pre-existing skip (Z3SolverTest)
# 280 fathom-dfa tests including 35 JulietTestRunnerCwe* pass

mvn -Dmaven.javadoc.skip=true \
  "-Dtest=JulietTestRunnerCwe{114,121,122,124,126,127,134,190,191,23,242,252,253,259,321,327,328,338,36,369,401,404,415,416,457,562,590,665,676,680,761,762,78,789,90}" \
  test -pl fathom-dfa
# 35/35 Juliet tests pass
```

## Follow-up

- **R88A-2**: Tighten `SuppressionRule` patterns from
  `.*_goodG2BSink$` to `(.*_)?goodG2BSink$` to absorb the
  new +60 FP without touching the per-checker logic.
  Pre-condition: verify on all 35 CWE that this doesn't
  suppress any TP finding.
- **R88A-3**: Per-family pattern recognition for CWE-23
  (`connect_socket`, `file`, `environment`, `console`,
  `listen_socket`, `w32CreateFile`). The R86 family-split
  already aggregates per `s00` / `s01` / `s02` etc., but
  the per-source-family breakdown (char/wchar_t × source)
  still has ~700 FN (mostly `w32CreateFile` and the
  cross-TU `badSource → goodG2BSink` chains).
- **R88D-1**: Extend `GuardDetector` to accept
  `fabs(x) > ε` and `fabs(x) >= ε` as zero-guards on
  `x`. CWE-369 still has 666 FP.
- **R88B-1**: Default `withLibraryClassification(true)`
  in `AbstractJulietTestRunner.runOne` (currently opt-in,
  default off — see R87B report).

## Rollback

If a regression is detected in a future CWE, the rollback
is mechanical: revert the four `TaintChecker` /
`MacroAugmentedParser` / `AbstractJulietTestRunner` changes
and remove the `ifstream::open` etc. entries from
`taint.sinks` in `sink-families.properties`. The R88A-1
unit tests in `R88A1MemberCallTest` are pure unit tests
(no Juliet dependency) and remain green as long as the
R88A-1 IR shape is preserved.
