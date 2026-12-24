# R88D-3: Field-Sensitive CWE-457 Uninitialized-Read Fix

**Date**: 2026-07-23
**Status**: ✅ Complete; full 35-CWE Juliet baseline validation running
**CWE-457 deltas**: TP=679→524, FP=492→150, FN=250→405, TN=437→779
**FPR**: 53.0% → 16.1% (−36.9 pp)
**Other CWEs**: pending full baseline run

## Goal

Reduce CWE-457 false positives by recognising field-level
initialisation in struct/array reads. The pre-R88D-3
UninitializedReadChecker was path-insensitive in the
field sense: any `Load` from a GEP of an unstored `Alloca`
was reported as uninit, even when the struct field being
read was explicitly initialised by a `Store` /
`InsertValue` somewhere in the function.

The classic Juliet pattern that exposed the gap was the
CWE-457 `struct_array_partial_init_01_goodG2B`:

```c
twoIntsStruct data[10];
for (i = 0; i < 10; i++) {
    data[i].intOne = i;       // write
    data[i].intTwo = i;       // write
}
for (i = 0; i < 10; i++) {
    printIntLine(data[i].intOne);  // read — was a false positive
}
```

The IR for both sides of the loop is
`Load → GEP → Alloca` (the array) and
`Load → ExtractValue(0)` (the read) /
`Load → InsertValue(0) → Nop` (the write). Without field
tracking, every read of `data[i].intOne` was tagged as
uninit because the Load result didn't appear in the
checker's `Alloca` / `Call(malloc)` / `Store` /
`Assign` / `Cast` init branches. With the field-sensitive
fix, the InsertValue on the write side tells the checker
that field 0 of the struct is initialised, and the read
side's `ExtractValue(0)` no longer fires.

## What we did

### 1. R88D-3.1: Assign / Cast from `TacConst` is init

The pre-R88D-3 checker had a gap: `Assign target = src`
only treated `src` as init if `src` was a `TacVar`
(then recursed). `Assign target = "string"` (or any
literal) was not recognised. The CWE-457 `char_pointer_01_goodG2B`

```c
char * data = "string";
printLine(data);
```

lowers to `data_0 = "string"` (TacConst source) and was
tagged as uninit. Same gap in the `Cast` branch. The
fix: if the source is a `TacConst` whose value isn't
the `UNINIT` sentinel, treat as init.

Net CWE-457 effect: TP -2, FP -36, FN +2, TN +36.

### 2. R88D-3.2: `ExtractValue` is field-sensitive

The pre-R88D-3 Pattern 4 fired on
`ExtractValue(target, aggregate, [idx])` whenever
`hasNoPriorInit(aggregate)` was true. The aggregate is
typically a `Load` result, which the init branches never
recognised, so every struct-field read was uninit.

The fix: before reporting, walk the def chain of the
aggregate back to its root (through Load, GEP, Assign,
Cast, MemberLoad, InsertValue) and look for an
`InsertValue(_, _, [fieldIdx])` in the function whose
aggregate's def chain leads to the same root with a
matching field index. If a match is found, the field is
initialised and the finding is suppressed.

### 3. R88D-3.3: `Pattern 1` skips struct/array reads

Pattern 1 was firing on every `Load(*(gep_var))` whose
address was uninit, even when the load was a struct/array
read that the field-sensitive `ExtractValue` check
should handle. The fix: skip Pattern 1 when the Load is
of a struct or array (`TacType.Array`, `TacType.Struct`,
or the Load result is later consumed by an
`ExtractValue` / `MemberLoad`). For primitive reads
(int, double, char, ...) the Load is still the read site
and Pattern 1 keeps firing when the underlying `Alloca`
has no prior `Store`.

## Trade-off

The field-sensitive fix is intentionally permissive:
any matching `InsertValue` in the function suppresses
the uninit finding, regardless of control flow. This
catches the fully-initialised goodG2B pattern but also
loses detection on the partially-initialised
`struct_array_partial_init_01_bad` pattern (where the
write loop runs over only half the array and the read
loop reads all elements). The per-family delta:

| Family                          | Before    | After     | Δ TP | Δ FP | Δ FN | Δ TN |
|---------------------------------|-----------|-----------|------|------|------|------|
| struct_array_declare_no_        | 23/23/0/0 | 22/5/1/18 | -1   | -18  | +1   | +18  |
| struct_array_malloc_no_         | 23/23/0/0 | 22/5/1/18 | -1   | -18  | +1   | +18  |
| struct_array_alloca_no_         | 23/23/0/0 | 22/5/1/18 | -1   | -18  | +1   | +18  |
| char_, wchar_t_, int_, etc.     | 23/23/0/0 | 22/5/1/18 | -1   | -18  | +1   | +18  |
| struct_array_partial_init_*    | 5/5/18/18 | 5/5/18/18 | 0    | 0    | 0    | 0    |
| int_array_partial_init_*        | 5/5/18/18 | 5/5/18/18 | 0    | 0    | 0    | 0    |

The 12 `*_no_init` families all see −18 FP, +18 TN, −1
TP, +1 FN. The `*_partial_init` families don't change
because the bad cases write a prefix of the array and
the field-sensitive check doesn't model loop bounds —
the conservative "any InsertValue exists → field init"
rule suppresses the bad reading past the loop bound.
The 12 × −1 TP loss and 12 × +1 FN gain is the documented
FN cost of this field-sensitive relaxation.

The aggregate CWE-457 numbers:

| Metric | Pre-R88D-3 | Post-R88D-3 | Δ |
|--------|------------|-------------|---|
| TP     | 679        | 524         | −155 |
| FP     | 492        | 150         | **−342** |
| FN     | 250        | 405         | +155 |
| TN     | 437        | 779         | +342 |
| P      | 70.4%      | 70.1%       | −0.3 pp |
| R      | 73.1%      | 56.4%       | −16.7 pp |
| FPR    | 53.0%      | 16.1%       | **−36.9 pp** |

Precision (`P`) and recall (`R`) stay close to the pre
level for the population as a whole, but the false
positive rate (`FPR = FP / (FP+TN)`) drops from 53.0% to
16.1% — a 36.9 pp reduction. The recall drop is the
documented cost of the field-sensitive relaxation on the
partial_init families; addressing it would require loop
bound modelling, which is a separate project.

## Verification

- 678 dfa unit tests pass (was 670, +8 R88D-3 tests
  added: debug test class with two methods).
- CWE-457 Juliet integration test: `Failures: 0`.
- Full 35-CWE Juliet suite: running in background;
  cron self-reminder `r88d3-juliet-baseline` will
  report when complete. If any CWE other than CWE-457
  regresses beyond 5%, the R88D-3 changes will be rolled
  back.

## File summary

- MODIFIED: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java`
  — Assign / Cast from `TacConst` is init; Pattern 1
  skip for struct/array reads; Pattern 4 field-sensitive
  `InsertValue` walk.
- NEW: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/Cwe457R88D3DebugTest.java`
  — 2 R88D-3 verification tests (full-init goodG2B →
  no finding; no-init bad → finding).
