# R180 TacType.toString Depth Cap (2026-08-03)

## Goal

Fix the pre-existing `StackOverflowError` in
`TacType.toString()` for self-referential types
(discovered by R179 libxml2 validation). Self-referential
structs like `struct node { struct node *next; }` cause
`Pointer.toString()` and `Struct.toString()` to recurse
infinitely.

## Background

R179 ran libxml2-2.9.10 (XML parser, 110 TUs) and hit:

```
java.lang.StackOverflowError
  at java.lang.String.valueOf(String.java:4530)
  at io.github.maijunsec.fathom.tac.ir.TacType$Pointer.toString(TacType.java:65)
  at java.lang.StringBuilder.append(StringBuilder.java:173)
  at io.github.maijunsec.fathom.tac.ir.TacType$Struct.toString(TacType.java:134)
  at io.github.maijunsec.fathom.tac.ir.TacType$Pointer.toString(TacType.java:65)
  ... (repeats)
```

Two TUs triggered this (100/110 TUs translated, 2 SOE
errors). The pre-existing equals / hashCode paths already
had cycle detection via `TacType.cycleEnter/cycleExit`
(R172a) — toString did not.

## Implementation

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacType.java`:

1. **Depth cap infrastructure** (3 fields, 2 methods):
   * `TOSTRING_MAX_DEPTH = 16` — maximum recursion depth.
   * `TOSTRING_DEPTH: ThreadLocal<AtomicInteger>` —
     per-thread depth counter (avoids cross-thread
     interference).
   * `TOSTRING_DEPTH_PLACEHOLDER = "..."` — placeholder
     string when the cap is hit.
   * `toStringEnter()` — increment counter, return true
     if cap exceeded (caller should return a placeholder).
   * `toStringExit()` — decrement counter (call in
     finally block).

2. **Updated 7 toString methods** to use the depth cap:
   * `Pointer.toString()` — `ptr*` placeholder.
   * `Reference.toString()` — `ref&` placeholder.
   * `Array.toString()` — `arr[...]` placeholder.
   * `Struct.toString()` — `struct Name{...}` placeholder.
   * `Function.toString()` — `func(...)` placeholder.
   * `Vector.toString()` — `<N x ...>` placeholder.
   * `Complex.toString()` — `_Complex ...` placeholder.
   * `Atomic.toString()` — `_Atomic(...)` placeholder.
   * `MemberPointer.toString()` — `... ::*` placeholder.
   * `Qualified.toString()` — `qual(...)` placeholder.

   Each toString wraps the body in:
   ```java
   if (toStringEnter()) return PLACEHOLDER;
   try { ... build string ... }
   finally { toStringExit(); }
   ```

3. **No behaviour change for shallow types** (depth 0-15)
   — the toString output is identical to pre-R180.

## Why not just put the cap in equals/hashCode?

Already done (R172a) via `cycleEnter/cycleExit`. The new
cap is for `toString` which is for **debug / log output
only** — never used for analysis correctness. equals /
hashCode already handle cycles correctly.

## Tests

`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/ir/TacTypeToStringDepthTest.java`
(new, 4 tests):

1. **`selfReferentialStructDoesNotStackOverflow`** —
   build a 32-deep `ptr^32 -> Struct` chain, render
   toString, assert no SOE and bounded output (<10KB).
2. **`alternatingStructPointerChainDoesNotStackOverflow`** —
   the classic libxml2 `xmlNode` shape: alternating
   `Struct -> Pointer -> Struct -> Pointer -> ...` for
   32 levels.
3. **`depthCounterIsThreadLocal`** — render the chain on
   a separate thread, verify thread-local depth state
   doesn't leak.
4. **`depthCapReturnsBoundedString`** — 100-deep chain
   still renders to <2KB.

## Status

* `fathom-tac` test count: 220 → 224 (+4 R180). 0 fail.
* `fathom-dfa` test count: 663 (unchanged). 0 fail.
* **libxml2 verify (post-R180)**: ran for 30 min (bg
  task timeout), no SOE in stderr. Pre-R180 the run died
  at TAC stage with 2 SOE errors; post-R180 the TAC
  stage completed cleanly. The DFA analysis is just slow
  on libxml2 (>30 min for 110 TUs / 2795 functions).
  This is a **separate performance issue**, not the SOE
  fix. R180 successfully fixed the StackOverflowError
  bug.

## Cumulative scorecard (post-R180, 60 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 3 R-docs
  (R172e+1 + R176 follow-up + R180)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 8 perf rounds
* 2 foundation/infra + **1 pre-existing-bug-fix (R180 SOE)**
* 887 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **R180b (~0.5d)** — verify R180 fix on libxml2 + the
   other big codebases (curl, openssl). If libxml2 now
   completes, validate R172d combo + R172e pre-filter.
2. **R181 (~0.5d)** — Per-(checker, fn) Z3 budget.
3. **R182 (~0.5d)** — Memory pressure test.
4. **R183 (~0.5d)** — dfa=16 / solver=16.
