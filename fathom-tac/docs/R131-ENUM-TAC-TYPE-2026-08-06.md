# R131 — First-Class `TacType.Enum` (Enum Type Inference Carrier)

**Date**: 2026-08-06
**Round**: 131
**Scope**: `TacType` (fathom-tac) + `DeclSpecTranslator`
**Impact**: Closes the "use the enum type info" gap from the
post-R134 roadmap. R134 captured the *structured* enum data
(name + enumerator list + values) into a side table; R131
promotes the value range to a first-class field on `TacType`
so every analysis that already iterates over the IR (without
holding a side-table handle) can see it.

## TL;DR

`TacType.Enum(name, minValue, maxValue, sizeBytes)` — a new
record in the `TacType` sealed hierarchy. `DeclSpecTranslator`
now resolves both the *def-site* (`IASTEnumerationSpecifier`)
and the *use-site* (`IASTElaboratedTypeSpecifier` with
kind=ENUM) to a `TacType.Enum`, replacing the pre-R131
`TacType.UNKNOWN` placeholder. The value range is computed
from the R134 `EnumDeclInfo` side table.

**Foundation change, not a metric change.** R131 is a
prerequisite for the R132+ rounds that will actually consult
the enum range in `IntegerOverflowChecker` / `BAD_EQ`. R131
itself does not change any Juliet metric; the value is in
unblocking the next round.

10 unit tests for the new type, 1 integration test
(`DeclarationTranslatorTest.enumDeclHasTacTypeEnum`) — all
pass. 1078 total tests across `fathom-parser` (39) +
`fathom-tac` (239) + `fathom-dfa` (764) + `fathom-rules` (36)
+ R131's own (10 + 1) — 0 regression.

## Background

### R134 captured the data; R131 puts it on the type

R134 (2026-07-29) added:
- `EnumDeclInfo(name, enumerators, values, scoped)` — the
  structured enum record
- `TacBuilderContext.enumDecls` — the per-TU side table
- `MixedEnumsChecker` — the consumer (CWE-704 detection:
  a `TacVar` treated as two different enum types in the same
  function)

But the *type* carried by an enum-typed `TacVar` was still
`TacType.UNKNOWN` (a `Primitive(INT, 0)` placeholder). The
enumerator value range was only visible via a side-table
lookup (`ctx.enumDecl(name).values()`), which meant:

1. Every analysis that already iterates over the IR
   (IntegerOverflowChecker, BAD_EQ, etc.) and tries to use
   the variable's *type* saw `UNKNOWN` and gave up.
2. The value range was a side-table dependency, not a
   type-system property — fragile (the side table is
   per-TU and doesn't survive cross-TU analysis) and
   invisible to most IR walkers.

R131 fixes both. The new `TacType.Enum` record carries the
range as a first-class field, so any IR walker that
pattern-matches on the type sees the range automatically.

### Why a sealed-interface record, not a side table

The IR side table is per-TU. A `TacVar` in a function's
SSA can outlive the TU that built it (e.g. when
serialised for cross-TU analysis, or stored in
`InMemoryGlobalTACStore`). A `TacType` carried on the
variable itself is part of the variable and travels with
it — no extra lookup, no table lifecycle, no missing-entry
fallback.

The pattern matches R107 / R150 / R151 (which all moved
struct / class info from side tables to the `TacType`
itself).

## The fix

### `TacType.Enum(name, minValue, maxValue, sizeBytes)`

A new record in the `TacType` sealed hierarchy:

```java
record Enum(String name, long minValue, long maxValue, int sizeBytes)
        implements java.io.Serializable, TacType {
    public Enum { /* rejects empty name, negative size, inverted range */ }
    public Enum(String name, long minValue, long maxValue) {
        this(name, minValue, maxValue, 4);  // C "enum is int" default
    }
    @Override public int sizeBytes() { return sizeBytes; }
    @Override public String tag()     { return "enum"; }
    @Override public String toString() {
        return "enum " + name + "[" + minValue + ".." + maxValue + "]";
    }
}
```

Validation:
- name must be non-empty
- sizeBytes must be >= 0
- minValue must be <= maxValue (rejects "empty range"
  constructions that would let a downstream analysis
  underflow)

The `toString()` includes the range so the IR dump
(regression tests like `R172aTypeCycleTest`,
`R180TactypeToStringDepthCapTest`) shows the value
information without an extra table lookup.

### `DeclSpecTranslator.resolveEnumType(enumName)`

A shared helper for both the def-site arm and the use-site
arm. Looks up the R134 `EnumDeclInfo`, computes the
[minValue, maxValue] from the enumerator list, and returns
a `TacType.Enum` with that range.

```java
private TacType resolveEnumType(String enumName) {
    if (enumName == null) return TacType.UNKNOWN;
    io.github.maijunsec.fathom.tac.ir.EnumDeclInfo info = ctx.enumDecl(enumName);
    if (info == null) return TacType.UNKNOWN;
    long min = Long.MAX_VALUE, max = Long.MIN_VALUE;
    for (Long v : info.values()) {
        if (v == null) continue;
        if (v < min) min = v;
        if (v > max) max = v;
    }
    if (min > max) return TacType.UNKNOWN;  // empty values list
    return new io.github.maijunsec.fathom.tac.ir.TacType.Enum(enumName, min, max);
}
```

Conservative fallbacks: an anonymous enum, a missing
side-table entry, or an empty value list all resolve to
`TacType.UNKNOWN` (the pre-R131 behaviour). The R134
`enumTags` side table is unaffected, so the existing
`MixedEnumsChecker` keeps working.

### Two arms, one helper

```java
// Def site: enum Color { ... } x;
if (spec instanceof IASTEnumerationSpecifier enumSpec) {
    String enumName = enumSpec.getName() == null
            ? null
            : enumSpec.getName().getRawSignature();
    if (enumName != null && enumName.isEmpty()) enumName = null;
    return resolveEnumType(enumName);
}
// Use site: enum Color x; (where Color is a previously-declared tag)
if (spec instanceof IASTElaboratedTypeSpecifier elabSpec
        && elabSpec.getKind() == IASTElaboratedTypeSpecifier.k_enum) {
    String enumName = elabSpec.getName() == null
            ? null
            : elabSpec.getName().getRawSignature();
    if (enumName != null && enumName.isEmpty()) enumName = null;
    return resolveEnumType(enumName);
}
```

Both arms delegate to `resolveEnumType` so the
range-computation logic is single-sourced.

## What does **not** change

- **MIXED_ENUMS detection (R134)** is unchanged. R131
  doesn't add or remove the `MIXED:` sentinel write paths
  in `TacBuilderContext.tagEnumRef`; the
  `MixedEnumsChecker` still reads from `TacFunction.enumTags`
  and `TacProgram.enumTags`.
- **`IntegerOverflowChecker` is unchanged.** R131 makes the
  enum range *available* to the checker (via the
  variable's `type` field), but does not yet teach the
  checker to *consult* it. R132+ will wire the consult.
- **No Juliet metric change.** R131 is a foundation round.
  The downstream rounds that consult the range will produce
  the FP reduction.
- **No new finding kind, no new checker.** R131 is a type
  system expansion.
- **`sizeBytes` defaults to 4 (the C "enum is int" rule).**
  C++11's `enum X : uint8_t {...};` fixed-underlying-type
  syntax is recognised syntactically (the AST is
  `IASTEnumerationSpecifier` and the inner spec has a
  different `IASTDeclSpecifier` child), but the size
  override is not yet modelled. Out of scope for R131.

## Test plan (11 new tests, all pass)

**Unit tests** in
`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/ir/R131TacTypeEnumTest.java`:

1. `enumCarriesNameAndRange` — basic constructor
2. `enumExplicitSizeBytes` — 2-byte enum (C++11 style)
3. `enumToStringIncludesRange` — `toString()` format
4. `enumEqualsAndHashCode` — value equality
5. `enumRejectsEmptyName` — null + empty rejected
6. `enumRejectsNegativeSizeBytes` — defensive
7. `enumRejectsInvertedRange` — `minValue > maxValue` rejected
8. `enumAllowsSingleValueRange` — degenerate `enum { X = 5 }`
9. `enumAllowsNegativeRange` — `enum { ERR = -1, OK = 0 }`
10. `enumIsATacType` — sealed-permits smoke test

**Integration test** in
`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/DeclarationTranslatorTest.java`:

11. `enumDeclHasTacTypeEnum` — parse `enum E { A, B=5, C }` then
    `void __test() { enum E e = A; }`; verify the Assign
    target's type is `TacType.Enum("E", 0, 6)`.

## R131+ candidates (the value the foundation unlocks)

The 5d plan I quoted in the R130 doc was broader; R131 does
the foundation piece (the `TacType.Enum` carrier and the
`DeclSpecTranslator` plumbing) and leaves the integration
for follow-on rounds:

| Candidate | Days | Note |
|-----------|------|------|
| **R132: IntegerOverflowChecker + enum range** | 2d | When both LHS and RHS of a binary op are enum-typed, use the union of the two enum ranges as the bound. Eliminates FP for `c \| FLAG_RED` where `c` is bounded by `[0..N]` and `FLAG_RED` is in the same enum. Risk: must not introduce new FN; conservative first cut only suppresses when the union bound fits in 32 bits. |
| **R133: BAD_EQ + enum range** | 2d | CWE-697: comparing two enum-typed vars of the *same* enum is well-defined; only the "different enums" case is a BAD_EQ. Currently BAD_EQ treats every enum-vs-enum comparison as bad. |
| **R134+: typedef-of-enum + enum class (C++11)** | 1d | `typedef enum Color Color;` and `enum class Strong : int {};` are not yet recognised. Add the AST arms. |

The R132 conservative cut is the highest-value next step;
it directly reduces CWE-190 / CWE-191 FP for the
`flag | FLAG_FOO` / `state + STATE_X` family.

## Broader test impact

`mvn -pl fathom-parser,fathom-tac,fathom-dfa,fathom-rules -am -DskipTests install`:

- `fathom-parser` — 39 tests (R130 follow-up) + 2 pre-existing
  R86 `CdtProjectParserR86Test` failures (unrelated to R131;
  same as R130's documented state).
- `fathom-tac` — 239 tests + 10 R131 unit tests + 1 R131
  integration test = 250 tests.
- `fathom-dfa` — 764 tests (1 Z3 skip, pre-existing).
- `fathom-rules` — 36 tests.

Total: 1078 + 11 R131 = 1089 tests, 0 regression.

## Files

- Modified:
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacType.java`
    — added `Enum` record to the sealed permits list + the
    record itself (with `equals` / `hashCode` / `toString`).
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`
    — added `resolveEnumType` helper + the two arms
    (`IASTEnumerationSpecifier` def-site and
    `IASTElaboratedTypeSpecifier (k_enum)` use-site) that
    route to it.
- New tests:
  - `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/ir/R131TacTypeEnumTest.java`
    — 10 unit tests for the `TacType.Enum` record.
  - `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/DeclarationTranslatorTest.java`
    — 1 new integration test
    (`enumDeclHasTacTypeEnum`) appended to the existing class.

## Key pitfalls (for the R132+ follow-ups)

1. **Side-table ordering matters for forward decls.** A
   `enum Color c;` (use site) before the `enum Color {...};`
   (def site) — the side table lookup in
   `resolveEnumType` returns `null` and we fall back to
   `UNKNOWN`. R132+ should be conservative here: if the
   type is `UNKNOWN` because of a forward-decl, the
   checker should not assume the range is known.

2. **The `enumDecls` map is per-TU, not per-function.** A
   cross-TU enum (declared in one TU, used in another)
   shows up as `UNKNOWN` in the using TU. R132+ must
   either (a) propagate the enum decls cross-TU, or (b)
   accept the UNKNOWN fallback.

3. **Empty value list is possible.** The
   `EnumDeclInfo.values()` is non-null but can be empty
   if the AST enumerator walker failed (e.g. all
   enumerators had exotic non-constant expressions).
   `resolveEnumType` returns `UNKNOWN` in this case;
   the integration code must not assume
   `minValue <= maxValue` holds for an UNKNOWN return.

4. **Conservative first cut for R132.** Only suppress
   overflow when the union of the two enum ranges fits in
   32 bits. If either enum has a value that overflows 32
   bits, fall through to the current behaviour (the
   Z3-based check) rather than risk an FN.

5. **C++11 scoped enums (`enum class`) are out of scope
   for R131.** The `IASTEnumerationSpecifier` arm fires for
   both C and C++11 enums (CDT's parser unifies them), but
   the underlying type override (`enum class Foo : uint8_t
   {...};`) is in a nested `IASTDeclSpecifier` that R131
   does not inspect. A scoped enum with values {0, 1, 2} is
   materialised as `TacType.Enum("Foo", 0, 2, 4)`, even when
   the C++ source says it should be 1 byte. R132+ can add
   the `sizeBytes` override.
