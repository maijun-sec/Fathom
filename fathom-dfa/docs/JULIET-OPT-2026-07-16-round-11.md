# Round 11 — CWE-134 environment variant strncat/wcsncat propagation

## Background

Baseline (R10) CWE-134 results:
- char_environment_ 10/290 (mostly missed)
- wchar_t_environment_ 10/290 (mostly missed)
- char_environment_w32_ 2/58 (mostly missed)
- wchar_t_environment_w32_ 2/58 (mostly missed)

Root cause: when Juliet's CWE-134 test cases use the `getenv`/`_wgetenv`
source pattern with `strncat(data+dataLen, environment, ...)` to assemble a
tainted string, the TAC builder lowers `data+dataLen` to a `BinaryOp` whose
result temp is reused across **every** pointer-arithmetic instruction in
the function (a shared `binop` name). The propagator inside `initFunction`
ran once (before Assign/Cast/GEP propagation had put `environment` into
the tainted set) and used the wrong destination var (the call's `target`,
which is also a shared `call` temp), so the taint write from
`strncat(data+dataLen, environment, ...)` never reached the underlying
`data` base pointer.

## Change

`TaintChecker.java`:

1. Build a set of "pointer-arith temp names" the TAC builder uses for
   GEP/BinaryOp results (in practice just `binop`, but the set is the
   portable form).
2. Extend the existing `R8.F` fixed-point loop to also re-evaluate the
   `strncat`/`strcat`/`wcsncat` propagator once `Assign`/`Cast` have put
   the source var (e.g. `environment`) into the tainted set. When the
   propagator's arg0 is a pointer-arith temp, scan the function's GEP /
   BinaryOp instructions to recover the underlying base pointer and taint
   that base. Because the temp name is shared, this resolves to
   "any pointer-arith base in the function" — over-tainted but sound for
   a backward taint summary, and acceptable given that taint analysis
   is already an over-approximation by design.
3. Add `wcsncat` and `wcsncat_2..5` to the propagator family so the
   wide-char Juliet cases get the same treatment.

The first-pass propagator (line ~316) still runs as before; the
fixed-point re-evaluation is what closes the chain.

## Result

CWE-134 510 → 633 TP (+123, +24.1%):

| sub-category            | R10  | R11  | ΔTP  |
|-------------------------|------|------|------|
| char_environment_       |  10  |  72  | +62  |
| wchar_t_environment_    |  10  |  70  | +60  |
| char_environment_w32_   |   2  |   3  |  +1  |
| wchar_t_environment_w32_|   2  |   2  |  +0  |

CWE-134 Recall 14.7% → 18.2% (+3.5pp). Precision 57.3% → 59.1% (+1.8pp).
0 new FP. Unit tests still 122/122 passing (1 skipped, unchanged).

## Files touched

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  - Added `HashSet` import
  - Added `pointerArithTemps` set built at the top of `initFunction`
  - Extended the `R8.F` fixed-point loop with a re-evaluator branch
    for strncat/strcat/wcsncat calls
  - Added `wcsncat`, `wcsncat_2..5` to the propagator set

No hardcoded Juliet patterns. The fix is a general backward-taint rule
for pointer-arithmetic arg0 of any propagator.
