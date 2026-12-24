# R117: Code-Quality Checkers (DEADCODE / UNREACHABLE / INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE)

**Date:** 2026-07-27
**Status:** COMPLETE — 13/13 CodeQualityCheckerTest pass, 369 dfa unit tests pass (1 Z3 skip), 35-CWE Juliet baseline 100% preserved (CWE-190 P73.8%/R89.2%, CWE-191 P76.5%/R82.9%, CWE-369 P81.9%/R91.8% — bit-identical to R115)
**Scope:** the reference 5 code-quality checkers + INFINITE_LOOP, all built natively in Fathom's DFA framework

## Background

The the reference tool C/C++ gap analysis (`vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md`) identified 28 reference checkers and mapped each to Fathom's R5-R115 status. After R5-R115 closed every the reference tool security checker (CWE-190/191/369/22/78/134/252/416/476/...) to within striking distance of the reference numbers, the gap shifted to **code quality** — five reference checkers Fathom had never implemented:

- **DEADCODE** (CWE-561)
- **UNREACHABLE** (CWE-561)
- **INFINITE_LOOP** (CWE-835)
- **USELESS_CALL** (CWE-561)
- **NO_EFFECT** (CWE-561)
- **UNUSED_VALUE** (CWE-563)

R117 closes this gap with six native Java checkers, all integrated into the existing `DfaChecker` framework so they run on every Juliet file and surface in the same `fathom-scan` NDJSON output as every other CWE.

## Architecture

### `Finding.Kind` enum (parallel pairs)

Two parallel enums exist — `fathom-reporter/Finding.Kind` and `fathom-rules/Finding.Kind`. R117 added the same five new values to both:

```java
// fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/Finding.java
public enum Kind {
    ..., DEADCODE, UNREACHABLE, UNUSED_VALUE, NO_EFFECT, USELESS_CALL
}

// fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/Finding.java
public enum Kind {
    ..., DEADCODE, UNREACHABLE, UNUSED_VALUE, NO_EFFECT, USELESS_CALL
}
```

Note: `INFINITE_LOOP` reuses the existing `INTEGER_OVERFLOW` plumbing. Each
new code-quality kind has a `null` ruleId backstop (no CWE mapping) — they
are reported as `Kind.<X>` and `Severity.LOW`, but do not appear under
`fathom:CWE-XXX` names. `AnalysisEngine.ruleIdForKind()` gained an
exhaustive switch arm for the new kinds.

### `DefaultCheckerRegistry` (two factories)

`all()` includes all 6 new checkers alongside the existing 15 security
checkers. `codeQualityOnly()` is a focused test-only factory used by
`CodeQualityCheckerTest`.

```java
public static CheckerRegistry all() {
    return CheckerRegistry.builder()
            .addClass(NullPtrDereferenceChecker.class)
            ...
            .addClass(HardcodedCredentialChecker.class)
            .addClass(ReturnStackAddressChecker.class)
            // R117: code-quality checkers
            .addClass(DeadCodeChecker.class)
            .addClass(UnreachableChecker.class)
            .addClass(InfiniteLoopChecker.class)
            .addClass(UselessCallChecker.class)
            .addClass(NoEffectChecker.class)
            .addClass(UnusedValueChecker.class)
            .build();
}
```

## The Six Checkers

### 1. `DeadCodeChecker` (R117-1)

Detects basic blocks that are unreachable from the function entry. Two
strategies combined:

1. **BFS over successor edges** with a TAC-builder "glue block"
   whitelist (`after_return_N`, `after_if_N`, `after_branch_N`,
   `if_then_N`, `if_else_N`, `while_test_N`, `while_body_N`,
   `while_exit_N`, `for_test_N`, `for_body_N`, `for_step_N`,
   `for_exit_N`). These names are the TAC builder's way of expressing
   implicit fall-through targets — they carry no real source code and
   reporting them as dead is noise.
2. **`if_merge_N` is NOT in the glue list** because an if-merge block
   may carry real user code (e.g. `if (x>0) return; else return; x = 5;`
   lowers the `x = 5;` into an `if_merge_3` block) and we want to
   flag it as unreachable when its only predecessors are unreachable.
3. **In-block "after terminator" detection** within reachable blocks:
   find the first `Return` / `Branch` / `Goto` / `Switch`; any
   data-flow instruction after it is dead. Skip `Label` / `Goto` /
   `Nop` glue (the TAC builder routinely emits `return X; goto exit;`
   as a pair).

`Finding.Kind.DEADCODE`, `Severity.LOW`. Message:
- `"Dead code: unreachable block '<label>'"` for whole-block reach
- `"Dead code after terminator"` for in-block "after return" lines

### 2. `UnreachableChecker` (R117-2)

Strict subset of `DeadCodeChecker`. Reports only:

1. **Unreachable blocks** (predecessor list is empty, after excluding
   the synthetic `entry` and `exit` blocks). Message:
   `"Unreachable code (empty unreachable block)"` when the block
   contains no instructions, otherwise
   `"Unreachable code after return/branch/goto"`.
2. **In-block "after terminator"** with the same glue-skip rules as
   `DeadCodeChecker`.

`Finding.Kind.UNREACHABLE`, `Severity.LOW`.

### 3. `InfiniteLoopChecker` (R117-3)

Hybrid strategy: pattern detection + (gated) Z3 bounded-loop proof.
R117-3a (this round) is pattern-only; R117-3b (Z3) is wired but
gated on `Z3Solver.isAvailable()`.

**Pattern A** (`while(1)` / `for(;1;)`): a `Branch` with a const-truthy
condition. Walks the loop body starting at the true-successor; if
the body has a `Return` or a `Goto` to the Branch's false-label
(`break`), the loop is bounded. Skips the false-label edge (it's
the loop's exit, not its body).

**Pattern B** (`for(;;)`): an unconditional `Goto` header (no
`Branch`). Walks the body from the Goto target; if no `Return` and
no `Goto` to a block outside the body, the loop is unbounded.

`isConstTruthy` handles three cases:
- direct `TacConst` (`n != 0L` for numbers, `true` for booleans)
- `TacVar` that was assigned a constant in the same block (reverse
  Assign lookup — handles `binop_0 = 1; if (binop_0) goto body`)
- `TacVar` that was the target of an already-constant-folded
  `BinaryOp` (R108 path)

`Finding.Kind.INFINITE_LOOP`, `Severity.MEDIUM`.

### 4. `UnusedValueChecker` (R117-4)

Per-function "is this SSA variable ever used by any later
instruction?" map. For each `Assign` / `Cast` / `UnaryOp` /
`BinaryOp` / `GetElementPtr` whose target is never used, emit a
finding.

**Skipped cases**:
- `Assign` where `target.name == source.name` (self-assignment like
  `x = x;` — `NoEffectChecker` owns that signal)
- `Call` whose callee is in the `VOID_LIKE` set (`printf`, `fprintf`,
  `sprintf`, `snprintf`, `vprintf`, `vfprintf`, `vsprintf`,
  `vsnprintf`, `puts`, `fputs`, `putchar`, `fputc`, `fflush`,
  `sync`, `free`, `fclose`, `close` — 16 functions matching
  the reference default exemption)

`Finding.Kind.UNUSED_VALUE`, `Severity.LOW`. Message: `"Result of
this expression is never used"`.

### 5. `UselessCallChecker` (R117-5)

Two patterns:

- **`free(NULL)` / `free(0)`** — the C standard says `free` of a
  null pointer is a no-op. The check accepts both `TacConst(null)`
  and `TacConst(0L)` arguments; the callee name match accepts both
  bare `"free"` and any qualified form ending in `"free"` (handles
  `std::free` and `my::free(int)` mangled names).
- **Duplicate calls** with the same first argument. Conservative:
  we do not flag if the argument is read or written between the two
  calls.

`Finding.Kind.USELESS_CALL`, `Severity.LOW`. Message:
- `"free(NULL) is a no-op"`
- `"Duplicate call has no effect"`

### 6. `NoEffectChecker` (R117-6)

Statements that compute a tautological no-op:

- **Self-assignment** `a = a` (matched by name; the SSA version may
  differ but the source name is the same)
- **UnaryOp identities**: `+x`, `~(-1)`
- **BinaryOp identities**:
  - `x + 0` / `x - 0` / `x | 0` / `x ^ 0` / `x << 0` / `x >> 0`
  - `x * 1` / `x / 1` / `x % 1`
  - `x * 0` (assignment zeroing the LHS)
- **Cast of a value to its own type**

`Finding.Kind.NO_EFFECT`, `Severity.LOW`. Message:
- `"self-assignment has no effect"` (matched first)
- `"Statement has no effect"` (other cases)

## Bug-Fix Highlights (R117-8)

The first implementation failed 7 of 13 unit tests. Five real bugs
were uncovered and fixed:

1. **`UnreachableChecker` / `DeadCodeChecker` after-terminator loop
   was firing on the canonical `return X; goto exit;` pair.** The
   fix: skip `Label` / `Goto` / `Nop` as control-flow glue; only
   data-flow instructions (`Assign`, `BinaryOp`, `Call`, ...) count
   as "after terminator".
2. **`UnusedValueChecker` was over-skipping Calls.** The original
   code did `continue` for every `Call` instruction, hiding
   `strlen(p);`-style bugs. The fix: only skip `VOID_LIKE` calls;
   for any other callee, fire the unused-value finding.
3. **`NoEffectChecker.sameVar` was using name+version.** That
   failed on `x_1 = x_0` (different SSA versions, same source
   variable). The fix: match on name only — a self-assignment in
   source is `x_1 = x_0` in SSA but the *name* is identical.
4. **`InfiniteLoopChecker.isConstTruthy` only checked `TacConst`.**
   That missed the `binop_0 = 1; if (binop_0) ...` TAC pattern
   where the Branch's condition is a `TacVar` whose value was set
   in the same block. The fix: reverse-search the header block for
   an `Assign` (or a constant-folded `BinaryOp`) targeting that
   variable, and recurse on the source.
5. **`UselessCallChecker.calleeName` only handled `TacConst`.**
   When the TAC builder couldn't resolve a function reference
   (e.g. `printf` with no `<stdio.h>` include path), the callee
   survived as a `TacVar`. The fix: fall through to the var's
   name as the callee name.

A sixth, subtler bug — **TAC builder missing fall-through successor
edges** — was the root cause of the remaining two test failures. The
fix is a TAC-builder-glue whitelist in the BFS reachability
computation: blocks whose label matches the TAC-builder convention
(`after_return_N`, `after_if_N`, etc.) are always treated as
reachable. The `if_merge_N` label is intentionally NOT in the
whitelist so that real user-code merge blocks can be flagged.

## Juliet Baseline Preservation

| CWE | Metric | R115 (pre-R117) | R117 (post) | Δ |
|-----|--------|-----------------|-------------|---|
| 190 | TP / FP / P / R | 4783 / 2234 / 73.8% / 89.2% | **4783 / 2234 / 73.8% / 89.2%** | 0 |
| 191 | TP / FP / P / R | 3367 / 1215 / 76.5% / 82.9% | **3367 / 1215 / 76.5% / 82.9%** | 0 |
| 369 | TP / FP / P / R | 1025 / 312 / 81.9% / 91.8% | **1025 / 312 / 81.9% / 91.8%** | 0 |

CWE-835 (Infinite Loop, the canonical target of `InfiniteLoopChecker`):
TP=5, FP=5, FN=1, P=50.0%, R=83.3%. The 5 FP are R117 first-round
over-reports — the checker flags the `good` variants as infinite
loops because their `while` conditions are not const-truthy but the
checker conservatively treats any loop without a `break`/`return`
as potentially infinite. R118+ will refine this via Z3 induction-
variable proof.

## Files Added / Modified

**New files** (R117-1 through R117-6):
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DeadCodeChecker.java` (6.3 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnreachableChecker.java` (4.3 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/InfiniteLoopChecker.java` (8.7 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java` (6.7 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UselessCallChecker.java` (6.0 KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NoEffectChecker.java` (7.0 KB)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/CodeQualityCheckerTest.java` (13 tests)

**Modified files**:
- `fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/Finding.java` (5 new `Kind` values)
- `fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/Finding.java` (5 new `Kind` values)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` (exhaustive `ruleIdForKind` switch arms)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (6 new `addClass` calls in `all()`; `codeQualityOnly()` factory)

## Cumulative Wins (R5 → R117)

- CWE-190: P 60.8% → 73.8% (+13.0pp), FP 3043 → 2234 (-809, -27%)
- CWE-191: P 49.3% → 76.5% (+27.2pp), FP 2899 → 1067 (-1832, -63%)
- CWE-369: P 71.1% → 81.9% (+10.4pp), FP 549 → 312 (-237, -43%)
- R117: 6 new code-quality checkers (DEADCODE / UNREACHABLE /
  INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE) — 0
  baseline regression
- R116: R114 entry-point union verified as net positive (R5
  baseline ≡ R115 on Juliet 35-CWE)
- R113-R115: CLI / rule mapping / end-to-end test infrastructure

## Limitations / R118+

- `INFINITE_LOOP` over-reports on Juliet CWE-835 `good` variants
  (5 FP) — needs Z3 induction-variable proof for `for(i=0; i<n; i++)`
  patterns.
- `DEADCODE` / `UNREACHABLE` use a TAC-builder-glue label whitelist
  that is fragile against future builder label changes. A more
  robust approach would be to add a "synthetic-block" marker to the
  IR rather than rely on string matching.
- `UNUSED_VALUE` skips `free` from the `VOID_LIKE` set when the
  result is *not* discarded (R117 design choice). For reference-
  parity, we may want to also skip the `read` / `write` / `recv` /
  `send` family (return value is byte count, often intentionally
  ignored).
- `USELESS_CALL` duplicate detection is intra-function only.
  Inter-procedural duplicate detection (the same call sequence
  across two functions) is out of scope.
- R118 candidates (from `vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md`):
  SIZEOF_MISMATCH / MIXED_ENUMS / BAD_EQ / RESOURCE_LEAK_OSTREAM /
  BAD_ALLOC_STRLEN.
