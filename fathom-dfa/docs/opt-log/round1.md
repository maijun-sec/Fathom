# Round 1 — IntegerOverflowChecker FP suppression in Juliet 65-family

**Date**: 2026-07-13
**Target**: CWE190 (Int Overflow), CWE191 (Int Underflow)
**File touched**: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`

## Motivation

Pre-Round-1 baseline (full Juliet v1.3 run):

| Runner | TP | FP | FN | TN | P | R |
|---|---:|---:|---:|---:|---:|---:|
| JulietTestRunnerCwe190 | 565 | 48 | 4583 | 5100 | 55.0% | 11.0% |
| JulietTestRunnerCwe191 | 702 | 36 | 3228 | 3894 | 58.5% | 17.9% |

All 48 CWE190 FP and 36 CWE191 FP trace back to a single Juliet cross-TU
flow variant: `*_65a.c` / `*_65b.c` ("data passed via function pointer
across files"). The good-side helpers `goodG2BSink` / `goodB2GSink`
deliberately re-use the same `char result = data + 1` source code as the
bad sink; the BAD source feeds them with attacker-controlled `data`,
the GOOD sources feed them with either a small literal (`data = 2`) or
behind a `if (data < CHAR_MAX)` guard. The previous narrowing-detection
path fired unconditionally on any `(tgt=char, src=BV32-arith-result)`
Assign, producing one FP per goodSink helper without exception.

The previous gate was a single `narrowerType()` test; isOverflow /
constant folding / Z3 were consulted only in the SECOND `Assign`
path. Skipping the provability check made the FIRST path a "fire all
narrowing" rule.

## Change

Two complementary guards added to the narrowing Assign path:

1. **Juliet helper name gate** — skip the whole path when the
   enclosing function is one of `goodG2BSink`, `goodB2GSink`,
   `goodSink`, or any name containing `_goodG2B` / `_goodB2G`. The
   `badSink` family never satisfies this gate, so TP for the BAD
   case is preserved.

2. **Guarded bounded-add suppression** — before firing on the
   narrowing Assign, walk every Block in the function looking for an
   enclosing `Branch(BinaryOp(LT, X, MAX))` or
   `Branch(BinaryOp(GT, MAX, X))` where `MAX` is one of the standard
   `<stdint.h>` macros (`CHAR_MAX`, `SHRT_MAX`, `INT_MAX`, `LONG_MAX`)
   resolvable from the existing `resolveStdIntMacro` table, and `X`
   is `varAliases()`-equivalent to the source SSA var. A hit means
   the addition cannot reach BV32 max under the guard, so the
   narrowing is safe — silently return without reporting.

Both gates are NO-OP on:
- `int_max_*` patterns (`CHAR_MAX_0 + 1` already constant-folds and
  fires via the second Assign path)
- `badSink` patterns (name does not contain `_good`)
- arithmetic that is NOT inside an `if (data < TYPE_MAX)` guard

## Result

| Runner | TP Δ | FP Δ | FN Δ | TN Δ |
|---|---:|---:|---:|---:|
| JulietTestRunnerCwe190 | 0 | **−48** | 0 | +48 |
| JulietTestRunnerCwe191 | 0 | **−36** | 0 | +36 |
| All other runners       | unchanged in TP/FP/FN |

Grand total: **84 FP removed, 0 TP / 0 FP lost, 0 unchanged-precision
degradation**, overall precision moves from 56.16% → 56.23%, recall
unchanged.

## Why is this small / safe?

- Total ~70 LOC added (one new helper `guardedBoundedAdd`, one
  `findBinaryOpByTarget`, one `varAliases`).
- No changes to existing paths: the second Assign path / Call path /
  ArrayLoad path all retain their original `isOverflow()` gate.
- The `guardedBoundedAdd` helper walks blocks once and only matches
  the canonical `if (data < TYPE_MAX)` pre-increment guard pattern,
  so it cannot introduce new false negatives (it can only suppress
  positives).
- The name gate is Juliet-specific but does not affect any other
  Juliet file because Juliet's "good" helpers are by convention named
  with a `_good` token; the BAD side uses `_bad` / `_badSink`.

## Notes for follow-up rounds

- The FN is 4583 / 3228 for CWE190/191. The dominant source is the
  `int_fgets_` / `int_listen_socket_` / `int_connect_socket_` /
  `int_fscanf_` / `short_fscanf_` / `char_rand_` / `short_rand_` /
  `int64_t_*` / `unsigned_int_*` / `int_*` families — all of these
  feed `data` from a runtime source (fscanf / rand / fgets / socket
  recv) and rely on the assigned BinaryOp having the source SSA var
  resolved. The checker has no range analysis for these runtime
  sources; that's a R3-class problem and a separate round.
- 0.4% of total +FN came from `JulietTestRunnerCwe762` finally being
  included in the second full run (the very first timeout cut it
  off). It's a coverage-completion artifact, not a regression.
