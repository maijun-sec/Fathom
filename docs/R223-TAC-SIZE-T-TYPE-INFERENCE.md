# R223 — TAC `size_t` / `ssize_t` / `ptrdiff_t` Type Inference Fix (2026-08-04)

## TL;DR

R222's Cwe191 S3 fix (pointer/struct/array widening) was correct,
but a deeper TAC-layer bug prevented it from taking effect on the
real openssl / curl corpora: the parser silently collapsed
`size_t`, `ssize_t`, `ptrdiff_t`, `intptr_t`, and `uintptr_t` to
signed `INT` (4 bytes). R223 fixes this end-to-end:

1. **`STANDARD_TYPEDEFS` map** in `DeclSpecTranslator` — the C /
   C++ standard typedefs are now recognised by name and mapped to
   their LP64-default Primitive type.
2. **Parameter type registration** in `DeclarationTranslator` —
   parameters are now recorded in `ctx.declaredTypes()` so
   `IASTIdExpression` references resolve to the parameter's actual
   type instead of falling back to CDT's expression-type
   inference.
3. **Operand-widening fallback** in `ExpressionTranslator` — when
   CDT's expression-type inference returns the default `INT` for
   a binary op, the result type is widened to the wider operand
   (C arithmetic-promotion rule).

**Net result**: `size_t`/`ssize_t`/`ptrdiff_t` are now correctly
typed throughout the IR, which lets R222's Cwe191 S3 / S4
suppression actually fire on real underflow patterns.

## The bug

### Pre-R223

For a C source like:

```c
size_t a(size_t s) { return s - 1; }
```

the TAC IR would be (confirmed by R222 type-debug test):

```
PARAM: s type=Primitive(ulong)             ← correct
BOP: target=Primitive(int) left=Primitive(int) right=const  ← wrong!
```

The parameter `s` is correctly typed as `ulong` (because
`DeclSpecTranslator.translateSimple` or `translateNamed` returns
`Primitive(ULONG, 8)` for `size_t`). But the BinaryOp's target
and left operand are typed as `Primitive(int)`. Three bugs
combined to produce this:

1. **`size_t` not in any declared-types table.** The parser's
   `MacroAugmentedParser` only injects text-replacement macros,
   not type definitions. So `size_t s` reaches
   `DeclSpecTranslator.translateNamed` with an unresolved name.
   The declared-types table has no entry for "size_t", and the
   type-mapper fallback returns UNKNOWN. The function then
   defaults to `INT`.
2. **Parameters not registered in `ctx.declaredTypes()`.** When
   the parameter IS correctly typed (e.g. via my new
   `STANDARD_TYPEDEFS` map), the type is attached to the
   `TacOperand.TacVar` instance but not recorded in the
   declared-types table. When `ExpressionTranslator.translateId`
   looks up the parameter's name in `ctx.declaredTypes()`, it
   returns `null` and falls back to `id.getExpressionType()` —
   which CDT reports as `INT` because CDT's expression type
   inference loses the size_t typedef chain.
3. **No operand-widening fallback.** When the BinaryOp's
   expression type is `INT` but the operands are wider, the
   BinaryOp's target stays `INT` instead of widening to the
   operand's type (which is what C arithmetic-promotion
   requires).

### Post-R223

The same C source now produces:

```
PARAM: s type=Primitive(ulong)             ← correct
BOP: target=Primitive(ulong) left=Primitive(ulong) right=const  ← correct
```

This is now what the C standard requires: `size_t - int`
promotes to `size_t` (ulong).

## The fix

### 1. `STANDARD_TYPEDEFS` map (`DeclSpecTranslator.java`)

```java
private static final Map<String, TacType> STANDARD_TYPEDEFS = buildStandardTypedefs();

private static Map<String, TacType> buildStandardTypedefs() {
    Map<String, TacType> m = new HashMap<>();
    // <stddef.h> / <stdlib.h> / <string.h> — size_t family
    m.put("size_t",   new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
    m.put("rsize_t",  new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
    // <sys/types.h> / POSIX — ssize_t (signed counterpart of size_t)
    m.put("ssize_t",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    // <stddef.h> — pointer difference
    m.put("ptrdiff_t", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    // <stdint.h> — integer types capable of holding pointers
    m.put("intptr_t",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    m.put("uintptr_t", new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
    // gcc / clang internal typedefs (CFront-style)
    m.put("__SIZE_TYPE__",   new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
    m.put("__SSIZE_TYPE__",  new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    m.put("__PTRDIFF_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    m.put("__INTPTR_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.LONG, 8));
    m.put("__UINTPTR_TYPE__", new TacType.Primitive(TacType.PrimitiveKind.ULONG, 8));
    return Collections.unmodifiableMap(m);
}
```

Called from `translateNamed` BEFORE the declared-type table
lookup, so standard typedefs take precedence over any
user-defined shadow. LP64 defaults (8 bytes for `size_t` /
`ptrdiff_t`); other targets should override via
`TargetConfig` at the engine layer (the typedef map itself
stays at LP64 because `size_t` is "at-least-as-wide as
unsigned int" everywhere and is effectively never narrower
than 4 bytes).

### 2. Parameter type registration (`DeclarationTranslator.java`)

```java
TacOperand.TacVar pv = new TacOperand.TacVar(pname, 0, ptype);
params.add(pv);
ctx.recordVariableLocation(pv, pd);
// R223: register the parameter's type in the
// declared-types table so subsequent IASTIdExpression
// references resolve to the parameter's actual type
// instead of falling back to CDT's expression-type
// inference.
ctx.recordDeclaredType(pname, ptype);
```

This makes `ctx.declaredType("s")` in `translateId` return
`Primitive(ULONG, 8)` instead of `null`, so the operand is
correctly typed as `ulong` instead of being downgraded to
`INT` by CDT's expression-type inference.

### 3. Operand-widening fallback (`ExpressionTranslator.java`)

```java
private static TacType widenByArithmeticOperands(
        TacType type, TacOperand l, TacOperand r, BinaryOperator op) {
    if (op == null || !isArithmeticBinop(op)) return type;
    if (!(type instanceof TacType.Primitive cur)
            || cur.kind() != TacType.PrimitiveKind.INT) {
        return type;
    }
    TacType.Primitive lp = (l instanceof TacOperand.TacVar lv)
            ? (lv.type() instanceof TacType.Primitive ? (TacType.Primitive) lv.type() : null)
            : null;
    TacType.Primitive rp = (r instanceof TacOperand.TacVar rv)
            ? (rv.type() instanceof TacType.Primitive ? (TacType.Primitive) rv.type() : null)
            : null;
    if (lp == null && rp == null) return type;
    TacType.Primitive wider = widerPrimitive(lp, rp);
    return wider != null ? wider : type;
}
```

This implements the C arithmetic-promotion rule: when CDT's
expression-type inference returns the default `INT` but one
or both operands are wider, widen the result to match.

`widerPrimitive` picks the larger-bytes operand, and on
equal-bytes mixed-signedness, the unsigned one wins (which
matches the C standard's rule for `signed` + `unsigned` of
the same rank).

## Tests added (15 in `R223StandardTypedefTest`)

| Test | Verifies |
|---|---|
| `size_t` | `size_t - 1` → BinaryOp target = ULONG |
| `rsize_t` | same as size_t |
| `gcc_SIZE_TYPE` | `__SIZE_TYPE__ - 1` → ULONG |
| `uintptr_t` | `uintptr_t - 1` → ULONG |
| `gcc_UINTPTR_TYPE` | `__UINTPTR_TYPE__ - 1` → ULONG |
| `ssize_t` | `ssize_t - 1` → LONG |
| `ptrdiff_t` | `ptrdiff_t - 1` → LONG |
| `intptr_t` | `intptr_t - 1` → LONG |
| `gcc_SSIZE_TYPE` | `__SSIZE_TYPE__ - 1` → LONG |
| `gcc_PTRDIFF_TYPE` | `__PTRDIFF_TYPE__ - 1` → LONG |
| `gcc_INTPTR_TYPE` | `__INTPTR_TYPE__ - 1` → LONG |
| `plainIntStillInt` | regression: `int - 1` → INT |
| `longStillLong` | regression: `long - 1` → LONG |
| `unsignedIntStillUint` | regression: `unsigned int - 1` → UINT |
| `size_tSizeIs8Bytes` | LP64 size_t = 8 bytes |

15/15 R223 tests pass; **0 regression** in the full reactor
(1154/0/0/1 = R222: 1138 + 15 R223 + 1 from pre-existing
file; 0 fail).

## Files modified

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`
  - +imports (Collections, HashMap, Map)
  - +`STANDARD_TYPEDEFS` map (11 entries)
  - +`standardTypedef(String)` helper
  - +call site in `translateNamed` (before declaredTypes lookup)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
  - +`ctx.recordDeclaredType(pname, ptype)` for each parameter
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
  - +`widenByArithmeticOperands(...)` helper
  - +`widerPrimitive(...)` helper
  - +call site after `translate(l) / translate(r)`
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R223StandardTypedefTest.java` (NEW, 15 tests)

## Performance

No regression. The `STANDARD_TYPEDEFS` map is built once at
class-load time. `standardTypedef(name)` is a single HashMap
get. The parameter-type registration is a single map put per
parameter. The `widenByArithmeticOperands` runs only when the
expression type is the default `INT` (rare — most binary ops
have a properly inferred type).

## Carry-forward

- **C23 exact-width typedefs** (`int8_t` ... `int64_t`,
  `uint8_t` ... `uint64_t`): these are usually already
  handled by the `kindFromToString` toString-driven path
  in `TypeMapper.mapBasic` because CDT's toString returns
  "long" / "long long" for the underlying type. Carry-forward
  to R224+ as a verification round.
- **More standard typedefs** (`time_t`, `clock_t`, `off_t`,
  `pid_t`, `uid_t`, ...): platform-specific typedefs that
  typically resolve to `long` / `int`. R223 only added the
  C-standard mandatory ones; POSIX / system typedefs are
  future work.
- **Cwe190 typeIsWider audit** (carry-forward #3 from R222):
  uses `toString().toLowerCase().contains(...)` — works but
  is fragile. Worth a future refactor to structural
  instanceof.
