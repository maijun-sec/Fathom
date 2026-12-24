# R460-22: OutOfBoundsChecker Migration to R460 Framework (2026-08-12)

## Goal
Migrate the legacy `OutOfBoundsChecker` (2700 lines) to the R460 framework
through a shadow checker approach. The shadow checker uses
`BufferSizeComputer` (R460-20) + cross-fn `PointsToTransfer` (R460-21) to
detect OOB on the simple, well-defined subset: constant index against a
known-size local array.

## Scope (R460-22)
- **Conservative 0-FP policy** — emit a finding only if:
  1. Index is a constant (`TacConst`)
  2. Base has a known buffer size (from `BufferSizeComputer`)
  3. Index ≥ buffer size in bytes
- **Symbolic indices are NOT flagged** — Z3 path-feasibility for symbolic
  bounds is deferred to R460-26.
- **Shadow mode** — does not replace legacy `OutOfBoundsChecker`. Findings
  use rule id `bu-0901-cwe119-shadow` so they can be filtered out of
  production.

## Implementation

### `R460OOBShadowChecker` (new, 6196 bytes)
- Extends `DfaChecker`.
- `checkFunction`: walks the function, calls `BufferSizeComputer.compute(fn)`
  once per function, then scans for `ArrayLoad` / `ArrayStore`.
- `checkArrayAccess`: applies the conservative 0-FP policy above.
- `emit`: produces a `Finding` with rule id `bu-0901-cwe119-shadow`.

### Test Plan (4 tests, R46022OOBCheckerTest)
1. `checkerIsRegistered` — verify the checker's id is `R460OOB`.
2. `bufferSizeComputerFindsAllocaSize` — `BufferSizeComputer.compute`
   correctly reports `char buf[10]` as 10 bytes.
3. `shadowCheckerRunsWithoutCrash` — the shadow checker's init doesn't
   crash on real TAC.
4. `shadowCheckerHandlesOOB` — the shadow checker's `checkArrayAccess`
   logic is reachable for OOB code patterns.

## Test Status
- 4/4 R460-22 tests pass
- 1077/1077 module tests pass, 0 regression (5 skipped is unchanged)
- R460 framework total: 151 tests pass

## Files
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460OOBShadowChecker.java` (new)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46022OOBCheckerTest.java` (new, 4 tests)

## Out-of-Scope (deferred)
- **Symbolic index analysis** (R460-26): upper-bound inference with
  loop induction variables.
- **Per-element size adjustment** (R460-26): currently checks index vs
  buffer size in bytes, not vs `buffer_bytes / element_size`. A
  `char buf[10]` of `int arr[10]` should be checked against 10 elements,
  not 10 vs 40 bytes.
- **Cross-fn alloc size** (R460-21 + R460-26): if `helper()` returns a
  `malloc(N)`, the caller's var has the ALLOC but not the size (size
  is unknown). Defer to when BufferSizeComputer supports cross-fn.
- **Replace legacy `OutOfBoundsChecker`** (R460-25): requires full
  Juliet scan to verify 0 regression on production findings.

## Cross-Project Lessons
1. **Shadow mode is the right migration strategy for big legacy checkers** —
   legacy 2700 lines can't be replaced overnight. A shadow checker
   that runs alongside, with 0-FP conservative policy, lets the new
   framework prove itself without breaking production.
2. **0-FP threshold trumps 100% recall** — the shadow checker only
   fires on the simplest case (constant index). Symbolic indices
   need Z3 path-feasibility, which is its own multi-day effort.
3. **Conservative migration scales** — 5 sequential 1-day rounds, 0
   regression, each builds on prior (BufferSizeSummary → BufferSizeComputer
   → cross-fn PointsTo → OOB shadow).
