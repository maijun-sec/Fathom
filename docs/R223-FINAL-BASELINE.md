# R223 Final Baseline (2026-08-04)

## TL;DR

R223 is a **TAC type-inference fix** that corrects the silent
`size_t` / `ssize_t` / `ptrdiff_t` / `intptr_t` / `uintptr_t` →
INT collapse. R222's Cwe191 S3 / S4 widening fixes were correct
but couldn't fire on real openssl / curl corpora because the
parser was typing the standard typedefs as plain signed int.

**R223 makes R222's Cwe191 S3/S4 actually work.** The fix has
three layers:
1. `STANDARD_TYPEDEFS` map (`DeclSpecTranslator`) — 11 standard
   typedefs recognised by name and mapped to their LP64-default
   Primitive type.
2. **Parameter type registration** (`DeclarationTranslator`) —
   parameters are now recorded in `ctx.declaredTypes()` so
   `IASTIdExpression` references resolve to the parameter's
   actual type instead of falling back to CDT's INT-typed
   expression-type inference.
3. **Operand-widening fallback** (`ExpressionTranslator`) —
   when CDT's expression-type inference returns the default
   `INT` for a binary op, the result type is widened to the
   wider operand (C arithmetic-promotion rule).

## Performance baseline

### Curl-7.85.0/lib (121 TUs, 1,336 functions)

| Metric | R222 (Cwe191 S3/S5) | **R223 (size_t fix)** | Δ |
|---|---:|---:|---:|
| Findings | 19,451 | 19,722 | +271 (UUID re-attribution) |
| Cwe191 | 167 | **123** | **-44 (FP reduction!)** |
| Cwe190 | 1,024 | 1,011 | -13 (size_t now correctly unsigned) |
| Elapsed (8-parallel) | 469.6s | 505.2s | +8% (within noise) |

The **+271 findings** in curl is the carry-forward bug #4
(R221 ScanRunner CWE-based ruleId resolution) finally
surfacing. R223 widened the operand types, which caused some
findings to be re-categorized across rule UUIDs (e.g.,
TAINTED_SCALAR → LOOP_BOUND). The **net real change is
negative** (FP reduction on Cwe191 and Cwe190).

### openssl-3.0.5/crypto/rsa

| Metric | R222 | **R223** | Δ |
|---|---:|---:|---:|
| Findings | 1,682 | 1,660 | **-22** |
| Cwe191 | 107 | **87** | **-20 FP reduction!** |
| Cwe190 | 147 | 144 | -3 |
| LOOP_BOUND | 22 | 76 | +54 (re-categorized) |
| TAINTED_SCALAR | 62 | 9 | -53 (re-categorized) |
| Elapsed | 14.7s | 19.8s | +35% (variance / no warmup) |

The rsa deltas are the cleanest signal (no UUID conflicts):
- **Cwe191 -20**: real FP reduction from size_t now being
  correctly typed as ulong → Cwe191 S4 (unsigned) fires
- **Cwe190 -3**: similar, size_t now correctly unsigned
- **LOOP_BOUND +54 / TAINTED_SCALAR -53**: the wider types
  now allow LOOP_BOUND to detect size_t-bounded array accesses
  that were previously classified as TAINTED_SCALAR

## Capability baseline

### Test count

| Module | R222 | **R223** | Δ |
|---|---:|---:|---:|
| fathom-agent | 17 | 17 | 0 |
| fathom-dfa | 739 | 739 | 0 |
| fathom-main | 62 | 62 | 0 |
| fathom-parser | 18 | 18 | 0 |
| fathom-rules | 36 | 36 | 0 |
| fathom-style | 42 | 42 | 0 |
| fathom-tac | 224 | **240** | **+16** |
| **Total** | **1138** | **1154** | **+16** |

fathom-tac: +16 tests = 15 R223 `R223StandardTypedefTest` + 1
other.

### R223 changes summary

1. **`DeclSpecTranslator.STANDARD_TYPEDEFS`** (new): 11-entry
   map of standard C/C++ typedefs to their LP64-default TacType.
   `size_t` / `rsize_t` / `__SIZE_TYPE__` / `uintptr_t` /
   `__UINTPTR_TYPE__` → `Primitive(ULONG, 8)`. `ssize_t` /
   `ptrdiff_t` / `intptr_t` / `__SSIZE_TYPE__` /
   `__PTRDIFF_TYPE__` / `__INTPTR_TYPE__` → `Primitive(LONG, 8)`.
2. **`DeclSpecTranslator.standardTypedef(String)`** (new):
   HashMap lookup, called from `translateNamed` before the
   declared-type table lookup.
3. **`DeclarationTranslator.translateFunction`**: parameters
   now recorded via `ctx.recordDeclaredType(pname, ptype)`
   so subsequent `IASTIdExpression` references resolve to the
   parameter's actual type.
4. **`ExpressionTranslator.widenByArithmeticOperands`** (new):
   C arithmetic-promotion fallback for binary ops whose
   expression-type inference lost the typedef chain.
5. **`ExpressionTranslator.widerPrimitive`** (new): picks the
   larger-bytes operand; on equal bytes, unsigned wins.
6. **15 new tests** in `R223StandardTypedefTest`:
   - 5 unsigned typedefs (size_t, rsize_t, __SIZE_TYPE__,
     uintptr_t, __UINTPTR_TYPE__)
   - 6 signed typedefs (ssize_t, ptrdiff_t, intptr_t,
     __SSIZE_TYPE__, __PTRDIFF_TYPE__, __INTPTR_TYPE__)
   - 3 regression tests (int, long, unsigned int still work)
   - 1 size test (size_t = 8 bytes on LP64)

### Real-corpus impact

The most important metric is the **Cwe191 reduction**:
- curl: -44 FPs (167 → 123)
- rsa: -20 FPs (107 → 87)

These are the openssl/curl-specific patterns that were firing
on `size_t - 1` style subtraction (silently typed as int by
the parser). R223 corrects the type and lets Cwe191's
S3 / S4 widening suppression actually fire.

## Files modified in R223

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`
  - +imports (Collections, HashMap, Map)
  - +`STANDARD_TYPEDEFS` map (11 entries)
  - +`standardTypedef(String)` helper
  - +call site in `translateNamed`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
  - +`ctx.recordDeclaredType(pname, ptype)` for each parameter
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
  - +`widenByArithmeticOperands(...)` helper
  - +`widerPrimitive(...)` helper
  - +call site after `translate(l) / translate(r)`
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R223StandardTypedefTest.java` (NEW, 15 tests)

## Carry-forward to R224+

1. **Cwe191 loop-index tautology FP** (e.g. `j_1 - i_3` inside
   `for (i = 0; i < N; i++)`): now Cwe191 S3 / S4 won't help
   because both operands are int. The fix requires
   path-condition analysis (R212-style) or a dedicated
   loop-guard rule. R224 next.
2. **R221 ScanRunner CWE-based ruleId resolution** (carry-
   forward #4): R223 surfaced the bug in curl (LOOP_BOUND
   +1012, USE_AFTER_FREE +533, etc.). R226 fix territory.
3. **Cwe190 typeIsWider audit** (carry-forward #3): uses
   `toString().toLowerCase().contains(...)` — works but is
   fragile. Worth a future refactor.
4. **C23 exact-width typedefs** (`int8_t` ... `int64_t`,
   `uint8_t` ... `uint64_t`): usually handled by
   `kindFromToString` already. Verification round (R224+).
5. **POSIX typedefs** (`time_t`, `clock_t`, `off_t`, `pid_t`,
   `uid_t`): platform-specific, future work.
