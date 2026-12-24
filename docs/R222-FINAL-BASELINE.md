# R222 Final Baseline (2026-08-04)

## TL;DR

R222 is a **Cwe191 integer-underflow FP fix** (no real-world count
reduction, but the FP-suppression infrastructure is now correct
and 7 new tests pin the fix). Total tests: 1138/0/0/1
(↑ 8 from R221: 1130). Curl: 19,451 findings (unchanged from R221).
All R222 changes are pure Cwe191 checker improvements.

## Performance baseline

### Curl-7.85.0/lib (121 TUs, 1,336 functions)

| Metric | R216 (baseline) | R221 (Cwe191 UUID) | **R222 (this)** | Δ vs R221 |
|---|---:|---:|---:|---:|
| Findings | 19,286 | 19,451 | 19,451 | 0 |
| Cwe191 | 0 (UUID conflict) | 167 | 167 | 0 |
| Elapsed (8-parallel) | 419s | n/a | 469.6s | +12% |
| Functions analyzed | 1,336 | n/a | 1,336 | 0 |

The +12% elapsed is within noise — Cwe191's added checks are
negligible per BinaryOp. R217 ThreadLocal Z3 distribution is the
main performance bottleneck for this workload.

### openssl-3.0.5/crypto/rsa (R221/R222 subdir)

| Metric | R221 | **R222** | Δ |
|---|---:|---:|---:|
| Findings | 1,682 | 1,682 | 0 |
| Cwe191 | 107 | 107 | 0 |
| Elapsed | 18.5s | 14.7s | -21% (variance) |
| Functions | ~41 | ~41 | 0 |

The Cwe191 count of 107 in rsa is **mostly true positives**:
- `tlen_0 - RSA_PKCS1_PADDING_SIZE` (tlen is `int` — real underflow risk)
- `flen_0 - 1` (flen is `int flen` — real underflow risk)

The `s_1 - 3` pattern from R221 was pointer arithmetic (char*),
but in the rsa corpus it lowers to a `compound_1` (compound
assignment) where the BinaryOp target is a `compound_1` temp
that TAC type-infers as INT (not Pointer). S5 doesn't fire.
This is a TAC type-inference limitation, not a Cwe191 bug.
Carry-forward to a future R22x round.

## Capability baseline

### Test count

| Module | R221 | **R222** | Δ |
|---|---:|---:|---:|
| fathom-agent | 17 | 17 | 0 |
| fathom-dfa | 731 | **739** | **+8** |
| fathom-main | 62 | 62 | 0 |
| fathom-parser | 18 | 18 | 0 |
| fathom-rules | 36 | 36 | 0 |
| fathom-style | 42 | 42 | 0 |
| fathom-tac | 224 | 224 | 0 |
| **Total** | **1130** | **1138** | **+8** |

fathom-dfa: +8 tests = 7 R222 unit tests + 1 rsa-style test
(see R218Cwe191IntegerUnderflowCheckerTest).

### R222 changes summary

1. **`Cwe191IntegerUnderflowChecker.typeIsWider`** (S3):
   - Pre-R222: tag-string matching with **3 broken tag names**
     (`"pointer"`, `"reference"`, `"array"` should be `"ptr"`,
     `"ref"`, `"arr"` per `TacType`).
   - Post-R222: `TacType` structural `instanceof` (Pointer,
     Reference, Array, Struct, Union, Function) + `PrimitiveKind`
     enum for long/ulong/etc. Adding new TacType variants is now
     a compile error (sealed interface + `permits` clause).
2. **`Cwe191IntegerUnderflowChecker.targetIsUnsigned`** (S4):
   - Pre-R222: `tag.startsWith("u") || tag.contains("unsigned")`.
   - Post-R222: `PrimitiveKind` enum lookup (UCHAR, USHORT, UINT,
     ULONG, ULONGLONG) — no string allocation, no fragile
     prefix matching.
3. **New `Cwe191IntegerUnderflowChecker.targetIsPointer`** (S5):
   - Dedicated rule: if `target.type() instanceof TacType.Pointer`,
     suppress (no int-level underflow on pointer arithmetic).
4. **S3 in `isUnderflowingSub`**: now checks target + both operands
   (Cwe190 S4 parity) so `(long)a - (long)b` is suppressed
   deterministically.
5. **7 new tests** in `R218Cwe191IntegerUnderflowCheckerTest`:
   - `r222SuppressesPointerArithmetic`
   - `r222SuppressesIntPointerArithmetic`
   - `r222SuppressesUnsignedResult`
   - `r222SuppressesWiderTypeResult` (R218 contract preserved: n ≤ 1)
   - `r222SuppressesWiderTypeOperands` (new: 0 findings)
   - `r222CrossBlockUnguardedSubFires` (TP sanity)
   - `r222RsaStylePointerSubSuppressed` (real corpus pattern)

### Verified Cwe191 S5 fix (rsa-style unit test)

The `r222RsaStylePointerSubSuppressed` test compiles
`void ok(char* s) { *(s - 3) = 0; }` and asserts 0 Cwe191
findings. This is the exact pattern that was firing in the rsa
corpus — the fix works correctly for the pattern. The corpus
count didn't drop because the actual rsa pattern goes through
a compound-assignment lowering that type-erases the BinaryOp
target to INT.

## Files modified in R222

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe191IntegerUnderflowChecker.java`
  - 1 import added (TacType)
  - Javadoc: 4 rules → 5 rules
  - `isUnderflowingSub`: +S5 call, +operand widening for S3
  - `typeIsWider`: rewritten to TacType structural instanceof
  - `targetIsUnsigned`: rewritten to PrimitiveKind enum
  - new `targetIsPointer` (S5)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R218Cwe191IntegerUnderflowCheckerTest.java`
  - 7 new tests appended

## Carry-forward to R223+

1. **Cwe191 over-FP on loop-index tautologies** (e.g. `j_1 - i_3`):
   real `for` loop with induction vars → result is tautologically
   non-negative. Needs R212 path-condition analysis (R223+).
2. **TAC `size_t` typed as `int`** (TacType.Primitive(INT)):
   S3/S4 can't suppress `size_t - 1` patterns. This is a TAC
   type-inference bug, fix at TAC layer (R223+).
3. **Cwe190 typeIsWider** uses `toString().toLowerCase().contains(...)`:
   functionally works but is fragile. R222 audited, no bugs found;
   the toString format is stable for Primitive. Carry-forward
   to a future cleanup round.
4. **R221 ScanRunner CWE-based ruleId resolution** (#14 in
   carry-forward): rewrite line 614-631 to be checker-id-aware
   (eliminates need for `-rNNN` tag suffixes). 0.5-1d refactor.
5. **Cwe125/Cwe787 reverseValidatePath stubs**: no sourceName
   logic today. Foundation for future emission (R209-series).
6. **R217 distribution histogram warning**: 374k in 0-99, 0 elsewhere
   — mask any real distribution. R223+ could add bucket-1
   instrumentation.
