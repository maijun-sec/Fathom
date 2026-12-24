# R45 — OOB index BinaryOp constant fold

Date: 2026-07-19

## Symptom

After R44 (memcpy `>=` → `>`, function-pointer resolution for
MemoryLeakChecker), the Cwe124 Buffer Underwrite Juliet
category was still at TP 252 / FP 252 (50 % precision). Per-
file output showed every `char_alloca_memcpy_*` /
`memmove_*` family file firing on `goodG2B`.

The canonical pattern is the
`dataBuffer[100-1] = '\0'` Store that follows the
`memcpy(data, source, 100*sizeof(char))` call. Both bad
and good variants include the same
`dataBuffer[100-1] = '\0'` (or
`data[100-1] = '\0'`) line, and the TAC lowers `100 - 1` to
a `binop_3 = 100 - 1` BinaryOp whose result is a fresh
TacVar (`binop_3`).

The OOB checker's `initState` handles the GEP via:

```java
long bound = summary.sizeOf(baseOp);
Long directIdx = extractConst(indexOp);     // null (TacVar)
if (directIdx == null) {
    directIdx = extractConstViaDefUse(s, indexOp);  // null (only UnaryOp)
}
if (directIdx != null) { ... return; }      // never taken
// symbolic Z3 path → Z3 picks 100, bound = 100, fire FP
```

The fast path never runs because the index is a TacVar.
The symbolic Z3 path treats `binop_3` as a fresh symbolic
value and Z3 picks 100 as a witness for `idx >= bound
(100)`, which fires on every `data[100-1]` even though
the actual index is the constant 99 (one below the
bound).

## Fix

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`

- Added `resolveIndexConst(TacOperand, TacFunction)`:
  walks the def-use chain for a constant index
  expression. Recognises:
  - `assign src -> dst` — recurse on the source.
  - `binop l OP r` (PLUS, MINUS, MULT, DIV, MOD, SHL,
    SHR, BITAND, BITOR, BITXOR) where both sides
    resolve to a concrete number — fold via the
    corresponding arithmetic op with overflow
    guards.
  - `cast x -> dst` — recurse on the source.
  - `unaryop -x` — negate the operand's constant.
  - Anything else: return the original operand
    unchanged so the symbolic path runs as before.
- Added `foldBinaryOp(TacInstruction.BinaryOp)`:
  best-effort constant fold of a BinaryOp. Returns
  null on any non-constant side or any overflow.
- The fold runs BEFORE the fast-path `extractConst`
  in `initState` so the folded value reaches the
  fast path directly.

After the fix, `extractConst(99)` returns 99, the
fast path runs, and `99 < 100` short-circuits to
"no fire" for the canonical `data[100-1] = '\0'`
case.

## Expected impact

- Cwe124: FP 252 → 0 (the 100-1 GEP pattern is the
  dominant fire).
- Cwe121/122/127/126: similar 100-1 GEP / 99-1
  GEP patterns should also drop. Cwe121 already
  dropped 141 FP in R42b (R41 R41.1+R41.2); R45
  should add more.
- Cwe126 / Cwe680: the loop-indexed GEPs
  (e.g. `arr[i]` where i is a loop var) remain
  symbolic; the Z3 path handles them with
  path-aware guards.

## Verification

- `Cwe124R43DebugTest` (during development) printed
  the full OOB-checker trace for
  `CWE124_Buffer_Underwrite__char_alloca_memcpy_01.c`
  and confirmed the fold applied to every GEP in
  both `bad` and `goodG2B` (6 folds total, all to
  99) and the final findings list went from 1
  SUSPICIOUS_PATH to empty.
- 268 non-Juliet unit tests pass after the fix.
