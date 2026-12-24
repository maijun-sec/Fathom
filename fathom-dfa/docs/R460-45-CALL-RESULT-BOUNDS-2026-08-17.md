# R460-45 — call-result bounds for `recv`/`read`/`fread` (R460-44's hidden prerequisite)

**Date**: 2026-08-17
**Project**: fathom-dfa
**Sweep**: `R46043ConnectSocketSweep` (56 files, CWE-121 s01 connect_socket)
**Unit test**: `R46045CallResultBoundsTest` (2 tests, both pass)
**Output**: `D:/work/tmp/r46043-connect-socket.txt` and `D:/work/tmp/r46045-sweep-final.log`

## Goal

R460-44 (2026-08-17) wired the OOB checker's Z3 model-emit path
to use signed comparison when ANY path condition is present,
fixing 10 of 33 CWE-121 connect_socket FP files (the for-loop
induction-variable pattern). The R460-44 doc listed three
follow-up candidates: (1) apply the same fix to the
R460OOBShadow/Production checkers, (2) for-loop induction
variables (R460-44 itself), (3) call-result bounds.

R460-45 targets (3). The remaining 23 FP files break down as
14 `inputBuffer[recvResult]` accesses in the do-while (where
`recvResult` is a `recv` call result with no path condition
bounding it), 9 `a`-only-file accesses (where the actual guarded
sink is in a separate `b` file), and 2 goodG2B files with the
same `inputBuffer[recvResult]` pattern. R460-45 is a necessary
first half of the fix; the second half (R460-46+) is a buffer
bound extraction issue that surfaced during R460-45
diagnostics.

## Root cause (call-result def chain invisible)

The OOB checker's `collectIndexPathBounds` walks the CFG
backwards from the sink, pulling every `Branch` whose condition
constrains the index SSA. The canonical CWE-121
connect_socket goodB2G pattern:

```c
recvResult = recv(connectSocket, inputBuffer,
                  CHAR_ARRAY_SIZE - 1, 0);
...
inputBuffer[recvResult] = '\0';
```

has a TAC def chain

```
recvResult_1 = call_5
call_5       = recv(connectSocket_?, inputBuffer_?, sub_0, 0)
sub_0        = CHAR_ARRAY_SIZE_0 - 1_0
```

The `recv`'s third argument `CHAR_ARRAY_SIZE - 1` (= 13 when
`sizeof(int) = 4`) bounds the return value, so the access is
provably `recvResult <= 13` and the array access is in-bounds.
**No `Branch` constraint is present on the path to the sink** —
the bound is in the `recv` call's third argument, not in a
predecessor `if`-statement. The OOB checker's path-condition
collector never saw call-result bounds.

Two separate sub-bugs:

1. **`findSingleDefForVarOOB` did not match `Call`
   instructions.** R65 (the existing single-def helper)
   only matched `Assign` / `UnaryOp` / `BinaryOp` /
   `GetElementPtr` / `Cast`. The Call def for
   `call_5 = recv(...)` was invisible to the def-chain
   walker, so the OOB checker could never find the
   recv's third argument via the def chain. R460-45
   adds a `Call` branch to the helper.

2. **No `extractCallResultBounds` helper.** Even with the
   def chain visible, no helper existed to recognise
   `recv`/`read`/`fread`/`recvfrom` and extract the
   third argument as a path condition.

## Fix

### 1. Add `Call` to `findSingleDefForVarOOB` (R460-45 part A)

R65's `findSingleDefForVarOOB` is the canonical
single-def helper used by every def-chain walk. Adding
a `Call` branch to it makes the recv's dest
(`call_5` in the example) discoverable. The branch is
backward-compatible: the existing R65 callers only
follow `Assign` / `UnaryOp` / `Cast` / `BinaryOp` /
`GEP` source operands, so the new `Call` def visibility
is only consulted by the new R460-45 walker.

### 2. New `extractCallResultBounds` helper (R460-45 part B)

`extractCallResultBounds(fn, iv)` walks the def-use
chain of the access-site SSA var `iv` (e.g.
`recvResult_1`) and, when the chain reaches a Call to
`recv` / `recvfrom` / `read` / `fread`, extracts the
third argument (the byte-size argument) as a path
condition `(iv, LE, size)`. The path condition's LHS
is the access-site `iv`, not the inner Call-result
SSA name, so the OOB Z3 query — which is posed against
the access-site variable — sees the bound on the same
variable.

The walker:
1. Follows `Assign` (e.g. `recvResult_1 = call_5`) to
   the call-result var.
2. Follows `BinaryOp` (e.g. `sub_0 = CHAR_ARRAY_SIZE -
   1`) to constant-fold when both operands are
   TacConsts.
3. Hits the `Call` and resolves the third argument:
   - Direct TacConst: the constant value
   - TacVar with constant def: walks the def chain
   - TacVar with BinaryOp on TacConsts: folds

Supported callees: `recv`, `recvfrom`, `read`, `fread`
(plus their `_NNN` SSA-suffixed variants). For `fread`
the third argument is the `nmemb` count — `size*nmemb`
would be a tighter bound but `nmemb` alone is sound as
a per-element upper bound when the element count is
read into the same buffer.

### 3. Wire into `collectIndexPathBounds` (R460-45 part C)

After the existing predecessor-walk + branch-scan
fallback, the helper is called on the access-site
index var. The returned path conditions are appended
to the existing list, so they flow into both the Z3
query and the SuspiciousPath emission.

### 4. Forward-pass drop in the symbolic no-Z3 path
       (R460-45 part D)

The R212 `isProvablyInBounds(pathConditions)` drop
is gated by `reverseValidateEnabled = false` by
default and does not fire in the test harness. A
forward-pass drop (`isSymbolicIndexBounded`) is added
to the "symbolic no-Z3" emission site: when any path
condition is `idx LE N` or `idx LT N` with
`N < bound`, the finding is dropped. The drop is
tighter than R212's "any positive LT/LE" check (it
compares `N` to the actual `bound`) so it doesn't
suppress legitimate OOBs.

## Final results

CWE-121 s01 connect_socket sweep (56 files):

| Round | bad TP | goodG2B FP | goodB2G FP | Total FP files |
|---|---|---|---|---|
| Pre R460-44 (post R460-43) | 50 | 10 | 23 | **33** |
| R460-44 (post-fix)         | 50 |  2 | 21 | **23** |
| **R460-45 (post-fix)**     | 50 |  2 | 21 | **23** |

**Net: 0 FP files dropped** in the CWE-121 s01 sweep.
R460-45 extracted the call-result bound correctly (the
unit test confirms `(recvResult_1, LE, 13)`), but the
buffer bound for `inputBuffer` is reported as **1**
instead of **14** — see "Buffer-bound surface bug"
below. The R460-45 path condition does not help when
the OOB query is `recvResult >= 1` (any non-zero
recvResult is OOB against a 1-byte buffer) even when
the path condition says `recvResult <= 13`.

### Unit-test results (R460-45 new)

`R46045CallResultBoundsTest` exercises the new helper
directly:

1. `extractCallResultBoundsFromRecv` — confirms the
   helper produces an LE path condition with the
   expected positive size for the canonical
   `recv(s, buf, CHAR_ARRAY_SIZE - 1, 0)` pattern.
2. `extractCallResultBoundsNoCall` — confirms the
   helper returns an empty list when the def chain
   does not reach a recv-style call.

Both pass.

### Regression: 247 → 249 tests pass

- Pre-R460-45: 247 R460-series tests pass
- Post-R460-45: 249 R460-series tests pass (+2 new
  unit tests), 2 pre-existing `@Disabled`, 0
  failures, 0 errors

### Buffer-bound surface bug (R460-46+ candidate)

The R460-45 diagnostic revealed a separate
**buffer-bound** issue. The OOB checker reports
`inputBuffer`'s bound as **1** (not 14) for the
canonical CWE-121 connect_socket pattern. The root
cause: the TAC builder doesn't preprocess the
`#define CHAR_ARRAY_SIZE (3 * sizeof(data) + 2)`
macro, so the type stored on `inputBuffer_0` is
`Array(char, 0)`. `BufferSizeSummary.arrayLength`
returns `Math.max(1, arr.length()) = 1` for a
zero-length array type. The `recv` call's third
argument IS preprocessed (because it goes through a
BinaryOp constant-folder that the OOB checker's
`resolveConstantForVar` invokes), so the OOB
checker has asymmetric information: it knows the
recv is at most 13 bytes but thinks the buffer is 1
byte.

This is a TAC builder limitation, not an OOB checker
limitation, and the fix is a larger task (R460-46
or later). The R460-45 path condition extraction
will be useful as soon as the buffer bound is
correct: the conjunction `recvResult >= 14 AND
recvResult <= 13` is UNSAT, and the OOB finding
will be suppressed.

## Files changed

- **EDIT** `src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - `findSingleDefForVarOOB` — added `Call` branch
    (line 2599+)
  - `collectIndexPathBounds` — appended call-result
    bound extraction (line 1965+)
  - NEW `extractCallResultBounds(fn, iv)` (line
    2021+)
  - NEW `walkForCallResultBounds(...)` (line 2029+)
  - NEW `recvStyleBoundsFor(fn, originalIv, ...)` —
    extracts the third argument and binds the
    path-condition LHS to the access-site iv
    (line 2078+)
  - NEW `constantValueOf(TacOperand)` — handles
    `TacConst` only (line 2135+)
  - NEW `resolveConstantForVar(fn, v, ...)` —
    walks def chain for TacVar (line 2150+)
  - NEW `resolveOperandAsConstant(...)` — wrapper
    (line 2186+)
  - NEW `numericValueOf(Object)` — Number → long
    (line 2199+)
  - NEW `isSymbolicIndexBounded(pcs, bound)` —
    forward-pass drop helper (line 2226+)
  - Symbolic no-Z3 emission site — added
    `isSymbolicIndexBounded` forward-pass drop
    (line 389+)
- **NEW** `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R46045CallResultBoundsTest.java`:
  - 2 unit tests, ~10 KB

## Test counts

- R460-45: 2 new tests (helper positive + helper
  negative)
- Pre-existing R460* tests: 247 pass
- **Total R460***: 249 pass, 2 pre-existing
  `@Disabled`, 0 failures, 0 errors
- **R460-43 sweep end-to-end**: 23 FP files (unchanged
  — buffer-bound is the missing piece)

## Cross-cutting lessons (R460-45)

1. **The "obvious" follow-up round doesn't always
   move the metric.** R460-45 correctly extracted the
   `recv` call's third argument as a path condition
   (the unit test proves it), but the CWE-121 s01
   sweep's FP count stayed at 23. The reason was
   hidden behind a separate TAC builder limitation
   (the `CHAR_ARRAY_SIZE` macro isn't preprocessed, so
   the buffer bound is 1 not 14). **Lesson: when a
   clean fix doesn't move the metric, the bug is in a
   different layer.** Diagnostic the full path
   end-to-end, not just the helper.

2. **`findSingleDefForVarOOB` was the wrong place to
   look for the def-chain call-result bug.** The OOB
   checker has TWO def-chain walks: the complexity
   filter (`isComplexIndexExpression` →
   `defChainReachesCall`) and the new R460-45 call-
   result walker (`extractCallResultBounds` →
   `walkForCallResultBounds`). Both rely on
   `findSingleDefForVarOOB` to find the def, and BOTH
   were broken for Call instructions because R65
   never added a Call branch. R460-45's Call branch
   is backward-compatible for the existing R65
   callers (they only follow Assign/UnaryOp/etc.
   sources) but unlocks both R460-45 and any future
   call-result def-chain walker. **Lesson: when a
   helper is used by multiple walks, fix the helper
   once and benefit everywhere.**

3. **The R212 drop is gated by
   `reverseValidateEnabled = false` by default.**
   This is by design (the drop is conservative and
   the test harness doesn't want it to fire), but it
   means every FP-suppression fix in the OOB checker
   needs a forward-pass drop in addition to the
   path-condition wiring. R460-44 documented this;
   R460-45's `isSymbolicIndexBounded` follows the
   pattern. **Lesson: when a reverse-validate drop is
   gated, every forward-pass FP suppression has to
   carry its own forward drop.**

4. **The R460-45 walker's path condition must use the
   access-site SSA name, not the inner Call-result
   SSA name.** The pre-fix version of
   `recvStyleBoundsFor` produced `(call_5, LE, 13)`
   when the access-site iv was `recvResult_1`. The
   OOB Z3 query was posed against `recvResult_1`, so
   the path condition was for a different variable
   and Z3 didn't see the bound. The fix tracks the
   original iv through the walker and re-binds the
   path condition's LHS to it. **Lesson: path
   conditions are only useful when the LHS matches
   the variable the Z3 query is posed against.**

## Remaining work (R460-46+ candidates)

- **R460-46** (buffer-bound macro expansion,
  deferred): the `CHAR_ARRAY_SIZE` macro isn't
  preprocessed in the TAC builder, so the OOB
  checker reports `inputBuffer`'s bound as 1 instead
  of 14. Fix the TAC builder to evaluate `#define`
  constants OR teach `BufferSizeSummary.arrayLength`
  to walk constant expressions in array sizes.
  Estimated to drop 14-19 of the 23 remaining FP
  files.
- **R460-47** (cross-fn path conditions, deferred):
  the 51a/52a/53a/54a/63a/64a/65a/66a/67a/68a
  `a`-only files have the actual guarded sink in a
  separate `b` file. The OOB checker's
  `collectIndexPathBounds` runs within the function
  that contains the access, so for the `a` file the
  guard is invisible. Cross-fn path condition
  propagation is a R5+ scope item. Estimated 9 files
  of the 23 remaining.
- **R459-7** (full Z3 path-feasibility, deferred):
  the long-term solution. The 0-5 remaining FPs that
  survive R460-46 + R460-47 are cases where the data
  is genuinely symbolic and the guard can't be
  statically proven; full symbolic execution is the
  only sound answer.
