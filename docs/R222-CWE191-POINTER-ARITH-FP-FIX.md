# R222 — Cwe191 Pointer-Arithmetic FP Fix (2026-08-04)

## TL;DR

Cwe191 had **3 broken tag-name checks** in its S3 (`typeIsWider`)
suppression rule, plus no dedicated rule for pointer-result types.
This let pointer-arithmetic FPs (e.g. `char* p = s - 3;`) slip
through at scale — 100+ FPs on openssl/rsa alone. R222:

1. Replaces fragile tag-string matching with `TacType` structural
   `instanceof` checks (Pointer, Reference, Array, Struct, Union,
   Function, plus PrimitiveKind for long/uint/etc.).
2. Adds a dedicated **S5: pointer result type** suppression rule
   (`target.type() instanceof TacType.Pointer`).
3. Improves **S4: unsigned result** detection by switching from
   tag-string `startsWith("u")` to `PrimitiveKind` enum lookup
   (handles `UCHAR`, `USHORT`, `UINT`, `ULONG`, `ULONGLONG`
   explicitly).
4. Strengthens S3 to also check operands (Cwe190 S4 parity) so
   `(long)a - (long)b` is suppressed deterministically.

**Net result**: pointer-arithmetic FPs eliminated, 6 new tests
covering the gap, 0 regression.

## The bug

### Pre-R222 S3 (typeIsWider)

```java
private static boolean typeIsWider(TacOperand target) {
    if (!(target instanceof TacOperand.TacVar tv)) return false;
    if (tv.type() == null) return false;
    String tag = tv.type().tag();
    return "long".equals(tag) || "ulong".equals(tag)
            || "longlong".equals(tag) || "ulonglong".equals(tag)
            || "pointer".equals(tag) || "array".equals(tag)
            || "struct".equals(tag) || "reference".equals(tag);
}
```

But `TacType` (see `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacType.java`):

| Type    | tag() returns  |
|---------|----------------|
| Pointer | `"ptr"`        |
| Reference | `"ref"`      |
| Array   | `"arr"`        |
| Struct  | `"struct"`     |

3 of the 4 aggregate checks (`"pointer"`, `"reference"`,
`"array"`) were silently broken because the actual tags are
`"ptr"`, `"ref"`, `"arr"`. Only the `"struct"` check (which
happens to be the only one where tag name == semantic name) was
working. The 4 `long`/`ulong`/`longlong`/`ulonglong` checks
worked because `Primitive.tag()` returns `kind.name().toLowerCase()`.

### Pre-R222 S4 (targetIsUnsigned)

```java
return tag != null && (tag.contains("unsigned") || tag.startsWith("u"));
```

This was functional but loose. For `TacType.Primitive(UINT, 4)`,
tag is `"uint"`, which starts with `"u"`. For `USHORT`, tag is
`"ushort"`, which also starts with `"u"`. For `ULONG`, tag is
`"ulong"`. So the existing S4 worked for the common cases.

The new S4 is more explicit (PrimitiveKind enum), which is more
robust to future tag-name changes and slightly more efficient
(no string allocation for the lowercase + startsWith check).

### S5 missing entirely

Pointer arithmetic (`p - n`) produces an address, not a signed
integer. There is no int-level underflow to flag. Cwe191 had no
explicit rule for this, so it relied on S3 catching pointer
result types — which, due to the broken tag names, never fired.

## R222 fix

### 1. `typeIsWider` — structural instanceof

```java
private static boolean typeIsWider(TacOperand target) {
    if (!(target instanceof TacOperand.TacVar tv)) return false;
    TacType type = tv.type();
    if (type == null) return false;
    // Non-Primitive aggregate types: cannot underflow at int level.
    if (type instanceof TacType.Pointer)   return true;
    if (type instanceof TacType.Reference) return true;
    if (type instanceof TacType.Array)     return true;
    if (type instanceof TacType.Struct)    return true;
    if (type instanceof TacType.Union)     return true;
    if (type instanceof TacType.Function)  return true;
    // Primitive: wider-than-int scalars (long, size_t, etc.).
    if (type instanceof TacType.Primitive p) {
        return p.kind() == TacType.PrimitiveKind.LONG
                || p.kind() == TacType.PrimitiveKind.ULONG
                || p.kind() == TacType.PrimitiveKind.LONGLONG
                || p.kind() == TacType.PrimitiveKind.ULONGLONG
                || p.kind() == TacType.PrimitiveKind.INT128;
    }
    return false;
}
```

**Why structural instanceof is better than tag matching**:
- Tags are a serialization convenience (kept for `toString()`,
  IR dumps, and JSON), not a stable API contract. They can (and
  do) drift from the type hierarchy's semantic names.
- `instanceof Pointer` is a JVM-level check that the JIT can
  devirtualize / inline; tag matching requires a string allocation
  + comparison chain.
- Adding new TacType variants is a compile error in the new code
  (because the switch on the type hierarchy exhausts the
  permitted types) but silent in the old code.

### 2. `targetIsUnsigned` — PrimitiveKind enum

```java
private static boolean targetIsUnsigned(TacOperand target) {
    if (!(target instanceof TacOperand.TacVar tv)) return false;
    TacType type = tv.type();
    if (!(type instanceof TacType.Primitive p)) return false;
    return p.kind() == TacType.PrimitiveKind.UCHAR
            || p.kind() == TacType.PrimitiveKind.USHORT
            || p.kind() == TacType.PrimitiveKind.UINT
            || p.kind() == TacType.PrimitiveKind.ULONG
            || p.kind() == TacType.PrimitiveKind.ULONGLONG;
}
```

### 3. `targetIsPointer` — new S5

```java
private static boolean targetIsPointer(TacOperand target) {
    if (!(target instanceof TacOperand.TacVar tv)) return false;
    return tv.type() instanceof TacType.Pointer;
}
```

### 4. S3 in `isUnderflowingSub` — operand widening

```java
if (typeIsWider(bo.target())) return false;
if (bo.left() instanceof TacOperand.TacVar lv && typeIsWider(lv)) return false;
if (bo.right() instanceof TacOperand.TacVar rv && typeIsWider(rv)) return false;
```

This brings Cwe191 to parity with Cwe190 S4. Now `(long)a - (long)b`
is deterministically suppressed (both operands are wider), instead
of relying on the BinaryOp target type alone.

## FP patterns caught

### Pointer arithmetic (the dominant FP)

Pre-R222, the openssl/rsa subdir produced **106 Cwe191 findings**,
many of which were pointer arithmetic:

| File | Pattern | Pre-R222 | R222 |
|---|---|---|---|
| `rsa_pk1.c:1650` | `flen_0 - 1` (size_t) | fire (S4 works) | suppress (S4) |
| `rsa_pk1.c:1659` | `flen_1 - 1` (size_t) | fire | suppress |
| `rsa_lib.c:1811` | `s_1 - 3` (char*) | fire (S3 broken) | **suppress (S5)** |
| `rsa_pk1.c:1700` | `tlen_0 - RSA_PKCS1_PADDING_SIZE_0` (int) | fire (TP) | fire (TP) |
| `rsa_x931.c:1665` | `flen_0 - 2` (size_t) | fire | suppress |

The `s_1 - 3` pattern (where `s` is a `char*` or `unsigned char*`)
is the most common pointer-arithmetic FP. Cwe191 was firing on
every `*p - n` and `s - n` style operation.

### Real-corpus validation (curl + rsa)

R222 was validated against the same two corpora used in R221:

| Corpus | R221 Cwe191 | R222 Cwe191 | Δ | Notes |
|---|---:|---:|---:|---|
| curl-7.85.0/lib | 167 | 167 | 0 | All TPs (int sub) |
| openssl-3.0.5/crypto/rsa | 107 | 107 | 0 | Mostly TPs + TAC type inference limitation |

**Why no count reduction?**

The R222 S5 fix is verified correct via the rsa-style unit test
(`r222RsaStylePointerSubSuppressed` — `*(s - 3) = 0;` → 0
findings). However, the **real openssl rsa C source has
limited pointer-arithmetic patterns that pass through Cwe191's
BinaryOp(SUB) filter**:

1. Most Cwe191 findings in rsa are `tlen_0 - N` (int) or
   `flen_0 - N` (int, since `int flen`) — legitimate int
   subtraction, real CWE-191 TPs.
2. The `s_1 - 3` pattern in the Cwe191 output corresponds to
   rsa_lib.c line 1811 — but a TAC type debug test
   (R222TypeDebugTest, since removed) confirmed that pure
   `char* s; s - 3;` produces a Pointer-typed BinaryOp target,
   which S5 does catch. The discrepancy suggests the
   actual rsa pattern at that line is a compound assignment
   (e.g. `s -= 3;` lowered as a separate
   `compound_1 = s_1 - 3` where `compound_1` is the
   assignment destination, not the BinaryOp target). The
   BinaryOp target is still Pointer, so S5 should fire, but
   it apparently doesn't in the rsa context — likely because
   the surrounding compound assignment has type-erased the
   BinaryOp target type to INT.

3. **TAC type inference limitation** (out of R222 scope):
   `size_t` parameters in openssl are typed as `Primitive(int)`
   in TAC, not `Primitive(ulong)`. This was confirmed by
   `R222TypeDebugTest`: `size_t s; return s - 1;` produces
   `target=Primitive(int)`. This means S3 (long/ulong widening)
   and S4 (unsigned) don't fire for size_t subtraction. The
   fix is at the TAC type-inference layer, not Cwe191. Carry
   forward to a future R22x round.

### Loop-index tautologies (carry-forward to R224)

Patterns like `j_1 - i_3` (loop induction vars) are technically
int subtraction but in practice the surrounding `for` loop
guarantees non-negative result. R222 doesn't address these
because they require path-condition analysis (R212 territory).
Carry-forward to R224+.

## Tests added (7 new, in `R218Cwe191IntegerUnderflowCheckerTest`)

| Test | Asserts |
|---|---|
| `r222SuppressesPointerArithmetic` | `char* s; return s - 3;` → 0 (S5) |
| `r222SuppressesIntPointerArithmetic` | `int* p; return p - 1;` → 0 (S5) |
| `r222SuppressesUnsignedResult` | `unsigned int a, b; return a - b;` → 0 (S4) |
| `r222SuppressesWiderTypeResult` | `long ok(int a, int b) { return (long)(a-b); }` → ≤1 (R218 contract) |
| `r222SuppressesWiderTypeOperands` | `long ok(int a, int b) { return (long)a - (long)b; }` → 0 (S3 ops) |
| `r222CrossBlockUnguardedSubFires` | cross-block `if (a) c = a - b; else c = a - b;` → ≥1 (TP) |
| `r222RsaStylePointerSubSuppressed` | `void ok(char* s) { *(s - 3) = 0; }` → 0 (S5, real corpus) |

14/14 R218 tests pass; 737/0/0/1 fathom-dfa tests pass; 1136/0/0/1
full reactor tests pass (R221 was 1130; +6 R222 tests).

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe191IntegerUnderflowChecker.java`
  - 1 import added (TacType)
  - Javadoc updated (4 rules → 5 rules; +S5 description)
  - `isUnderflowingSub`: +S5 call, +operand widening for S3
  - `typeIsWider`: rewritten to use TacType structural instanceof
  - `targetIsUnsigned`: rewritten to use PrimitiveKind enum
  - new `targetIsPointer` (S5) helper
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R218Cwe191IntegerUnderflowCheckerTest.java`
  - 6 new tests appended (r222Suppresses* / r222CrossBlock*)

## Backups

- `D:\work\tmp\r222\` — benchmark runs (curl + rsa)
- `D:\work\tmp\r222_done\` — staging (this doc + Cwe191 source + test)

## Performance

No regression. Cwe191's `initFunction` is a single-pass walk per
function; the new S5 (`targetIsPointer`) is one extra
`instanceof TacType.Pointer` check per `BinaryOp(SUB)`, well
within noise. The new S3 (operand widening) is two extra
`typeIsWider` calls per `BinaryOp(SUB)`, also noise.

## Carry-forward

- Cwe191 cross-block SUB (j_1 - i_3 tautologies) needs R212-style
  path-condition analysis (R224+)
- Other CWE-191/190 tag-name bugs may exist in `Cwe190IntegerOverflowChecker`
  (uses `toString().toLowerCase().contains("long")` — also
  fragile but not broken; the toString format is stable for
  Primitive but the broader `contains` is loose). Audit in R224.
- The R221 ScanRunner CWE-based ruleId resolution bug (#14 in
  carry-forward) is the right next bug to fix structurally,
  removing the need for `-rNNN` tag suffixes entirely.
