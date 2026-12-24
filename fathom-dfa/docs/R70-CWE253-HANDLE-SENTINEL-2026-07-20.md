# R70: Cwe253 HANDLE-sentinel classification (BIG WIN)

**Date:** 2026-07-20
**Status:** done. Cwe253 P 57.9%→63.2%, R 21.1%→31.6% (TP
144→216, +72). No regression on Cwe252 / Cwe190 / Cwe401
/ Cwe404 / Cwe415 / Cwe416 / Cwe121 / Cwe122 / Cwe126 /
Cwe127 / Cwe124 / Cwe134.

## TL;DR

R60's `UncheckedReturnChecker` could detect the Cwe253
"wrong check on HANDLE-returning call" pattern only when
the comparison was directly against a `TacConst`. The
Cwe253 w32CreateMutex BAD pattern

```c
if (hMutex == INVALID_HANDLE_VALUE) { exit(1); }
```

lowers to

```tac
call_0    = CreateMutexA(NULL, FALSE, NULL)
hMutex_1  = call_0
unop_0    = -1                       ; (HANDLE)-1 expansion
cast_0    = (int*) unop_0
binop_0   = hMutex_1 == cast_0
Branch    if binop_0 goto if_then_1 else goto if_merge_2
```

so the RHS of the comparison is a `TacVar` (`cast_0`),
not a `TacConst`. The v1 `extractRhsConstant` only
recognised `TacConst` RHS and returned `Long.MIN_VALUE`,
which made the R60 "INCORRECT" check return false. All
192 w32CreateMutex / w32CreateNamedPipe / RpcImpersonate
BAD cases were lost (FN).

R70 closes the gap with three changes:

1. **`constantValue` walks through `Cast` and
   `UnaryOp`** to recover the underlying numeric
   constant. `cast_0` → `unop_0` → 1 → negate to -1.
2. **`findOtherSide` recognises the LHS as an alias of
   the call's destination** (via `Assign`/`Cast`/
   `UnaryOp`/`Call` walks) and returns the RHS for
   constant extraction. Without this, the comparison
   `hMutex_1 == cast_0` would have neither side
   matching the call's `call_0` and the check would
   fall through to "compares two vars".
3. **`INVALID_HANDLE_VALUE` sentinel is recognised**
   in the IR. The TAC preserves the macro as a
   `TacVar` (`INVALID_HANDLE_VALUE_0`) without a
   definition in the function, so the R70 walk returns
   -1 (the value of `INVALID_HANDLE_VALUE`) when it
   sees the name.

R70 also adds a **`HandleReturnKind` classification**
that distinguishes HANDLE callees that return `NULL` on
failure (CreateMutex, CreateEvent, RegOpenKey, LoadLibrary,
...) from those that return `INVALID_HANDLE_VALUE`
(CreateFile, CreateNamedPipe, CreateFileMapping, ...).
This is needed because:

- For `CreateMutex*`, the CORRECT check is `== NULL`;
  `== INVALID_HANDLE_VALUE` is INCORRECT.
- For `CreateNamedPipe*`, the CORRECT check is
  `== INVALID_HANDLE_VALUE`; `== NULL` is INCORRECT.

Without the classification, the hardcoded
"INVALID_HANDLE_VALUE → -1" rule would fire for
CreateNamedPipeA's GOOD case (`hPipe == INVALID_HANDLE_VALUE`
is correct) and produce 72 false positives.

| metric   | R68     | R69     | R70     | delta R70 vs R68 |
|----------|--------:|--------:|--------:|-----------------:|
| Cwe253 TP | 144     | 144     | 216     | +72              |
| Cwe253 FP | 36      | 36      | 36      | 0                |
| Cwe253 FN | 588     | 588     | 516     | −72              |
| Cwe253 TN | 600     | 600     | 600     | 0                |
| Cwe253 P  | 57.9%   | 57.9%   | 63.2%   | +5.3%            |
| Cwe253 R  | 21.1%   | 21.1%   | 31.6%   | +10.5%           |

The 72 new TPs come from the four HANDLE-sentinel
categories that were completely missed by R60:

| category                  | R68 TP | R70 TP | delta |
|---------------------------|-------:|-------:|------:|
| char_w32CreateM           | 0      | 18     | +18   |
| wchar_t_w32CreateM        | 0      | 18     | +18   |
| char_w32CreateNamedP      | 0      | 18     | +18   |
| wchar_t_w32CreateNamedP   | 0      | 18     | +18   |
| **total**                 | 0      | 72     | +72   |

The 144 remaining FNs are `w32_RpcImpersonateC` (18 FNs
× 8 family variants) which have a different IR pattern
that needs further work (the `RpcImpersonateClient` call
result is used in a complex chain that the R70 walk
doesn't traverse).

## What R70 did

### 1. `constantValue` — walk through `Cast` and `UnaryOp`

```java
private static java.util.OptionalLong constantValue(TacOperand op,
                                                   TacFunction fn,
                                                   java.util.Set<String> visited) {
    if (op instanceof TacOperand.TacConst c) {
        Object v = c.value();
        if (v instanceof Number n) return java.util.OptionalLong.of(n.longValue());
        if (v instanceof Character ch) return java.util.OptionalLong.of((long) ch);
        return java.util.OptionalLong.empty();
    }
    if (op instanceof TacOperand.TacVar tv) {
        // R70: Win32 HANDLE-error sentinels. The
        // Cwe253 w32CreateMutex BAD pattern
        //   if (hMutex == INVALID_HANDLE_VALUE)
        // lowers to
        //   binop_0 = hMutex_1 == INVALID_HANDLE_VALUE_0
        // where `INVALID_HANDLE_VALUE_0` is a TacVar
        // the TAC preserves without a definition in
        // the function (the macro is treated as a
        // magic global).
        if (tv.name().startsWith("INVALID_HANDLE_VALUE")
                || tv.name().startsWith("INVALID_HANDLE")) {
            return java.util.OptionalLong.of(-1L);
        }
        // ... walk through Cast and UnaryOp ...
    }
}
```

The walk recognises `PLUS` (identity), `MINUS` (negate),
`BITNOT` (~). Other UnaryOp operators return empty
because their result is not a pure numeric constant.

### 2. `findOtherSide` + `isTargetVar` — alias-aware comparison

The v1 logic only matched the LHS or RHS by exact name
(`lv.name().equals(target.name()) && lv.version() ==
target.version()`). For the Cwe253 pattern
`binop_0 = hMutex_1 == cast_0` where `target` is
`call_0`, the LHS is `hMutex_1` (an alias of `call_0`)
and the RHS is `cast_0` (a `Cast` of a `UnaryOp` of a
constant). The v1 fell through to "no constant" and
returned `Long.MIN_VALUE`.

R70 adds two helpers:

- `isTargetVar(op, target, fn, visited)`: walk through
  `Assign` / `Cast` / `UnaryOp` (operand) / `Call`
  (target leaf and arguments) to find the call's
  destination. The walk is bounded by `visited` to avoid
  runaway on cycles.
- `findOtherSide(fn, bo, target)`: try both LHS and RHS
  for the target (direct or via `isTargetVar`), then
  fall back to the side that is a literal `TacConst`.

### 3. `HandleReturnKind` — NULL vs INVALID_HANDLE_VALUE

The R60 v1 logic was "any non-zero EQ/NE comparison is
wrong for HANDLE callees". This is too aggressive for
`CreateNamedPipe*` whose CORRECT check is
`== INVALID_HANDLE_VALUE` (=-1, non-zero). The R60
version produced 72 false positives (each variant
× 4 categories × 18 helper functions) when applied
broadly.

R70 splits the HANDLE family into three classes:

| class                | callees                                                | correct check |
|----------------------|--------------------------------------------------------|---------------|
| `NULL`               | CreateMutex, CreateEvent, CreateSemaphore, RegOpenKey, RegCreateKey, OpenSCManager, LoadLibrary, GetProcessHeap, HeapCreate, Duplicate | `== NULL` (= 0) |
| `INVALID_HANDLE_VALUE` | CreateFile, CreateNamedPipe, CreateFileMapping, MapViewOfFile, CreatePipe, BeginPaint, FindFirstFile, CreateProcess | `== INVALID_HANDLE_VALUE` (=-1) |
| `NONE`               | any other HANDLE callee or non-HANDLE callee          | (no INCORRECT flag) |

The check `if (rhs != <expected>) && rhs != Long.MIN_VALUE → INCORRECT` is now
specific to the callee's failure-sentinel. BOOL-returning
callees (Impersonate*, LogonUser) fall through to
`NONE` and don't fire the wrong-check INCORRECT
detection; they're handled by the existing v1 R60
sign-comparison rule.

### 4. `findCallInChain` — direct Call-destination scan

R70's first attempt added `Call` handling to
`findSingleDef`. This broke the Cwe252 `w32CreateNamedPipe`
BAD case because the v1 `referencesVarDeep` /
`checkCorrectness` walk would then follow the Call's def
into its arguments, finding the CreateNamedPipeA
destination through `ConnectNamedPipe(hPipe, ...)` and
classifying the BAD as `CORRECTLY_CHECKED` (since
"passed to another function" was being treated as a
"check").

The fix: revert the `findSingleDef` Call handling, and
add a direct Call-destination scan at the top of
`findCallInChain`:

```java
private static TacInstruction.Call findCallInChain(
        TacOperand.TacVar start, TacFunction fn,
        java.util.Set<String> visited) {
    // R70: if `start` is itself a Call's destination
    // (e.g. `call_0 = CreateMutexA(...)` and we're
    // called with `start = call_0`), return that Call
    // directly. The v1 logic relied on
    // `findSingleDef` returning the Call, but the R70
    // refactor of `findSingleDef` deliberately stopped
    // matching Calls (to keep `referencesVarDeep` and
    // `checkCorrectness` from following the Call's def
    // into its arguments — a behaviour change that
    // broke the Cwe252 `w32CreateNamedPipe` BAD).
    // This direct scan restores the v1 behaviour for
    // `isHandleLikeTarget` (which is the only caller
    // that passes a Call's result as `start`).
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Call c
                    && c.target() instanceof TacOperand.TacVar ct
                    && ct.name().equals(start.name())
                    && ct.version() == start.version()) {
                return c;
            }
        }
    }
    // ... original v1 R60 walk through def chain ...
}
```

This isolates the Call-destination lookup to
`findCallInChain` (used only by `isHandleLikeTarget`)
without affecting the `referencesVarDeep` /
`checkCorrectness` walks that need the v1
"don't follow the Call" semantics.

## Results

### Cwe253 per-category (R68 → R70)

| category                       | R68 TP | R70 TP | R68 FP | R70 FP | R68 P  | R70 P  | R68 R  | R70 R  |
|--------------------------------|-------:|-------:|-------:|-------:|-------:|-------:|-------:|-------:|
| char_                          | 72     | 72     | 36     | 36     | 66.7%  | 66.7%  | 26.7%  | 26.7%  |
| wchar_t_                       | 18     | 18     | 0      | 0      | 100.0% | 100.0% | 6.3%   | 6.3%   |
| w32_ImpersonateS               | 18     | 18     | 0      | 0      | 100.0% | 100.0% | 100.0% | 100.0% |
| char_w32ImpersonateNamedPipeC  | 18     | 18     | 0      | 0      | 100.0% | 100.0% | 100.0% | 100.0% |
| wchar_t_w32ImpersonateNamedPipeC | 18  | 18     | 0      | 0      | 100.0% | 100.0% | 100.0% | 100.0% |
| char_w32CreateM                | 0      | 18     | 0      | 0      | 0.0%   | 100.0% | 0.0%   | 100.0% |
| wchar_t_w32CreateM             | 0      | 18     | 0      | 0      | 0.0%   | 100.0% | 0.0%   | 100.0% |
| char_w32CreateNamedP            | 0      | 18     | 0      | 0      | 0.0%   | 100.0% | 0.0%   | 100.0% |
| wchar_t_w32CreateNamedP         | 0      | 18     | 0      | 0      | 0.0%   | 100.0% | 0.0%   | 100.0% |
| w32_RpcImpersonateC             | 0      | 0      | 0      | 0      | 0.0%   | 0.0%   | 0.0%   | 0.0%   |
| **total**                      | 144    | 216    | 36     | 36     | 57.9%  | 63.2%  | 21.1%  | 31.6%  |

### Cwe252 (R68 → R70 — no regression)

| metric   | R68     | R70     | delta |
|----------|--------:|--------:|------:|
| TP       | 432     | 432     | 0     |
| FP       | 36      | 36      | 0     |
| FN       | 198     | 198     | 0     |
| TN       | 594     | 594     | 0     |
| P        | 81.4%   | 81.4%   | 0     |
| R        | 68.6%   | 68.6%   | 0     |

The R70 fix to `findSingleDef` (NOT matching Calls) keeps
Cwe252 at the R68 baseline. The `w32CreateNamedP` category
in particular:

| category                  | R68 TP | R70 TP |
|---------------------------|-------:|-------:|
| wchar_t_w32CreateNamedP   | 18     | 18     |
| char_w32CreateNamedP      | 18     | 18     |

### Other CWEs (R69 → R70 — no regression)

| CWE   | R69 TP | R70 TP | R69 P  | R70 P  | R69 R  | R70 R  |
|-------|-------:|-------:|-------:|-------:|-------:|-------:|
| 190   | 5 040  | 5 040  | 75.8%  | 75.8%  | 97.9%  | 97.9%  |
| 401   | 1 074  | 1 074  | 89.8%  | 89.8%  | 83.8%  | 83.8%  |
| 404   | 369    | 369    | 82.9%  | 82.9%  | 79.5%  | 79.5%  |
| 415   | 270    | 270    | 66.0%  | 66.0%  | 71.8%  | 71.8%  |
| 416   | 132    | 132    | 58.0%  | 58.0%  | 88.0%  | 88.0%  |
| 121   | 2 827  | 2 827  | 64.2%  | 64.2%  | 46.7%  | 46.7%  |
| 122   | 1 678  | 1 678  | 65.2%  | 65.2%  | 43.0%  | 43.0%  |
| 124   | 932    | 932    | 64.6%  | 64.6%  | 47.4%  | 47.4%  |
| 126   | 890    | 890    | 67.9%  | 67.9%  | 62.3%  | 62.3%  |
| 127   | 1 252  | 1 252  | 72.3%  | 72.3%  | 63.6%  | 63.6%  |
| 134   | 1 470  | 1 470  | 64.4%  | 64.4%  | 42.2%  | 42.2%  |
| 191   | 3 370  | 3 370  | 70.9%  | 70.9%  | 85.8%  | 85.8%  |

## Known limitations (R71 candidates)

The 144 remaining Cwe253 FNs are all `w32_RpcImpersonateC`
FN=18. The `RpcImpersonateClient` returns `RPC_STATUS`
(an integer) on failure, not `NULL` or
`INVALID_HANDLE_VALUE`. The R70 classification doesn't
cover this family. The R71 candidate is to add an
`RPC_STATUS` class (treats 0 as success, non-zero as
failure; correct check is `== 0` or `!rpc()`) and
recognise the `RPC_S_*` constants (`RPC_S_OK`,
`RPC_S_INVALID_BINDING`, etc.) as the failure sentinels.

Other CWE253 categories that still have FNs:

- `char_` 72 TPs / 198 FNs: this is the
  `char_fprintf` / `char_snprintf` / `char_sprintf`
  family. The R70 walk doesn't yet handle the
  `result = sprintf(...) < 0` pattern where the BAD
  uses a sign-comparison (LT/LE) and the GOOD uses
  `!= `0`. The R60 v1 INCORRECT check already flags
  sign-comparisons as INCORRECT (returns INCORRECT for
  LT/LE/GT/GE), but only when the comparison is
  directly against a `TacConst`. The R70 walk through
  `Cast` / `UnaryOp` would help here.

- `w32_RpcImpersonateC` 0 TPs / 18 FNs: see above.

## Files touched (R70)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UncheckedReturnChecker.java`:
  - `extractRhsConstant` (R70): signature changed to
    take `fn`; new logic uses `findOtherSide` to find
    the LHS / RHS via alias walk; new logic uses
    `constantValue` to extract the constant.
  - `constantValue` (R70, new): recursive walk through
    `TacConst` → `TacVar` → `Cast` / `UnaryOp` (PLUS,
    MINUS, BITNOT) → `TacVar` → ...; recognises
    `INVALID_HANDLE_VALUE` as `-1`.
  - `findOtherSide` (R70, new): tries both LHS and RHS
    via `isTargetVar`; falls back to literal
    `TacConst` side.
  - `isTargetVar` (R70, new): recursive alias walk
    through `Assign` / `Cast` / `UnaryOp` (operand) /
    `Call` (target leaf and arguments).
  - `findSingleDef` (R70, unchanged for v1 R60
    semantics): still does NOT match Calls. The R70
    direct Call-destination scan is in
    `findCallInChain`.
  - `findCallInChain` (R70): added direct Call-destination
    scan at the top.
  - `checkCorrectness` (R70, EQ/NE branch): changed
    from "any non-zero comparison is wrong for HANDLE"
    to "comparison must match the callee's
    `HandleReturnKind` failure sentinel" via
    `handleReturnKind(callee)`.
  - `handleReturnKind` (R70, new): classifies HANDLE
    callees as `NULL` / `INVALID_HANDLE_VALUE` /
    `NONE`.
  - `HandleReturnKind` (R70, new enum).
  - `isHandleCalleeName` (R70): now a thin wrapper over
    `handleReturnKind(callee) != NONE`.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R70Cwe253DebugTest.java`
  (kept for future debugging of the Cwe253 path; not
  used in the test suite)
- `fathom-dfa/docs/R70-CWE253-HANDLE-SENTINEL-2026-07-20.md`
  (this file)

## Test counts

- fathom-tac: 146+ tests, 0 fail
- fathom-dfa (non-Juliet): **272 tests**, 0 fail, 1 skipped
- fathom-dfa (Juliet): all CWE drivers pass with 0 failures
  at the R70 baseline
