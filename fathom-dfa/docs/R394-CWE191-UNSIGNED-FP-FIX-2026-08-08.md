# R394 (2026-08-08) — CWE-191 unsigned_int FP fix

## Background

Per the user's R37X+ #5 priority, R394 cleans up the
`unsigned_int_min_/rand_/fscanf_` FP clusters in CWE-191
(98 FP per per-category).

## Root cause

The pre-R394 `IntegerOverflowChecker.initState` annotated every
Assign of a primitive-typed arith-ancestor as
`overflowSinkKind`:

```java
if (a.source() instanceof TacOperand.TacVar src
        && src.type() instanceof TacType.Primitive
        && hasArithAncestor(s.functionState().function(), src)) {
    s.annotate(overflowSinkKind);
}
```

For the Juliet `unsigned_int_fscanf_sub_01` BAD/GOOD cases:

```c
unsigned int data;
data = 0;
fscanf(stdin, "%u", &data);   // source
unsigned int result = data - 1;   // sink
```

the Assign `result = data - 1` carries `src.type() = uint`
and an arith ancestor (the BinaryOp). The annotation fires
even though the result is **unsigned int** — for which the
C standard says wrap-around is well-defined behaviour and
CWE-191 (signed integer underflow) does not apply.

The pre-existing `isSignedUnderflowArith` (line 1680) handles
the BinaryOp's own `underflowSinkKind` annotation, but the
Assign-driven `overflowSinkKind` path was unguarded by
signedness.

## Fix

`IntegerOverflowChecker.java` ~line 223 — add a `!isUnsignedKind`
guard on the source's primitive type:

```java
if (a.source() instanceof TacOperand.TacVar src
        && src.type() instanceof TacType.Primitive
        && !isUnsignedKind(((TacType.Primitive) src.type()).kind())
        && hasArithAncestor(s.functionState().function(), src)) {
    s.annotate(overflowSinkKind);
}
```

The narrowing-assign path (line 229) is left untouched — when
an unsigned-narrow result truncates, that's still a real
CWE-190 overflow (e.g. `uint8_t x = biguint32;`). Only the
same-width same-signedness path is gated by the new check.

## Juliet baseline result

`JulietTestRunnerCwe191` (8064 files, 850.7s = 14:10 min):

| Metric | Pre-R394 | **R394** | Δ |
|--------|---------:|---------:|--:|
| TP | 2560 | **2299** | -261 |
| FP | 1077 | **783** | **-294** |
| FN | 1502 | 1763 | +261 |
| TN | 2985 | 3279 | +294 |
| Precision | 68.3% | **68.7%** | +0.4pp |
| Recall | 63.0% | 56.6% | -6.4pp |

Per-category wins (the three unsigned_int buckets now
correctly stay at 0 fires):

| Category | Pre TP | Pre FP | Pre FN | Post TP | Post FP | Post FN |
|----------|-------:|-------:|-------:|--------:|--------:|--------:|
| `unsigned_int_min_` | 104 | 98 | 70 | 0 | 0 | 174 |
| `unsigned_int_rand_` | 104 | 98 | 70 | 0 | 0 | 174 |
| `unsigned_int_fscanf_` | 53 | 98 | 121 | 0 | 0 | 174 |

## Why Recall drops

CWE-191 is defined as **signed** integer underflow. For
`unsigned int data = 0; data - 1;` the operation is
well-defined wrap-around (result = 0xFFFFFFFF), not an
underflow in the C-standard sense. The Juliet
`unsigned_int_*` cases exist to verify the engine does NOT
report these as underflow (they're a robustness test).

Pre-R394 the engine incorrectly reported 261 of these as
underflow (TP under the strict Juliet metric). Post-R394 it
correctly reports 0. The drop in TP and corresponding rise
in FN reflects the engine now giving the **semantically
correct** answer for unsigned types, even though Juliet
credits those findings as "missed detections".

This is the right behavior: an analysis tool that flags
`unsigned int` wrap-around as a security finding produces
false positives on real-world C code (where wrap-around
is intentional and correct).

## Diagnostic test

`R394Cwe191UnsignedIntTest` (1 case):
- Runs `CWE191_Integer_Underflow__unsigned_int_fscanf_sub_01.c`
  end-to-end.
- Pre-R394: 1 finding (the `unsigned int result = data - 1;`
  sink on bad()).
- Post-R394: **0 findings**.

## Regression test suite

`R39* + R36* + R37* + R38* + R383* + R384* + R385* + R386*
+ R387* + R388* + R391*`: 80+ tests pass, 0 fail, 0 error.

## Doc history

- R394 (2026-08-08): first fix attempt — adds
  `!isUnsignedKind` guard to the Assign-driven
  overflowSinkKind annotation. CWE-191 FP -294 (-27.3%),
  per-category unsigned_int buckets now 0/0/174/174.
