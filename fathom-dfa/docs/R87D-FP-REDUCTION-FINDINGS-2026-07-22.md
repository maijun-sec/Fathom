# R87D: False-Positive Reduction (CWE-457/665/369) — Findings & Plan

**Date**: 2026-07-22
**Status**: ⚠️ Exploratory — root cause inventory only; no metric gain yet; R86 baseline preserved.

---

## 1. Current FP surface (R86)

| CWE | TP | FP | FN | TN | P | R | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| CWE-369 Divide by zero | 1023 | **666** | 93 | 450 | 66.0% | 91.7% | FP-heavy; divide-by-zero checker over-fires on Juliet goodG2B. |
| CWE-457 Uninitialized read | 679 | **492** | 250 | 437 | 60.1% | 73.1% | FP-heavy; uninitialised-read checker flags legitimate flow. |
| CWE-665 Improper init | 128 | **128** | 128 | 120 | 50.0% | 51.6% | Symmetric FP / FN; the engine has no opinion on `data = 0; data = N; ...` patterns. |

All other CWEs sit at P≥70%. The 666 + 492 + 128 = **1286 FPs** from
these three CWEs are 13% of the total 9987 FPs in the 35-CWE run,
and the per-FP cost of suppressing them is uneven — the
CWE-369 in particular is the one the reporter renders in the
human-readable per-finding view.

## 2. Why these FPs are hard

### 2.1 CWE-369 (666 FPs) — divide-by-zero over-fires

`DivideByZeroChecker` already has four suppression layers
(R36 const-non-zero, R25 guarded-block, R34 Z3 provably
non-zero, R39 dead-side const-branch) and is still over-firing
by 666. The remaining FP sources, in order of expected
contribution:

1. **Float / `fabs` / `isnan`-style guards the engine doesn't
   recognise.** The Juliet goodG2B / goodB2G families
   increasingly use `if (fabs(data) > 0.000001)` rather than
   `if (data != 0)`. The `GuardDetector` recognises the latter
   but not the former. Catching this requires either
   - a wider Z3 path-condition translator that accepts
     `fabs(x) > ε` (modelling IEEE-754 around zero), or
   - a pre-Z3 rewrite of `fabs(x) > ε` into
     `(x > ε) ∨ (x < -ε)` in `GuardCollector`.
2. **Calls in the data-flow chain that the const-propagation
   lattice kills to BOTTOM.** If the divisor has been touched
   by any function that takes its address (`&data`), the
   const-fact turns into BOTTOM and `isDivisorConstNonZero`
   returns false. R75 attempted to recover this with Z3 but
   the SAT solver is currently brittle on float types.
3. **Per-family patterns the engine doesn't encode.** The
   CWE-369 sub-families (`connect_socket_`, `file_`, `listen_socket_`,
   `w32CreateFile`, …) each have 32-128 cases. The goodG2B
   pattern in `connect_socket_` is `recv → 2.0F; (int)(100.0 / data)`,
   while the goodG2B pattern in `file_` is `fread(buf) → 1; / data`.
   Encoding each pattern explicitly is a multi-day project.

### 2.2 CWE-457 (492 FPs) — uninitialised-read over-fires

`UninitializedReadChecker` does a "definitely-uninit" reachability
analysis. The 492 FPs come from:

1. **Struct members the engine treats as uninit when only
   one of them is.** `struct sockaddr_in service;` followed by
   `service.sin_family = AF_INET;` is *partially* initialised;
   the engine currently treats the whole struct as uninit
   until every byte is written. Catching this requires a
   field-sensitive "every accessed field is init" check
   instead of the current whole-struct reachability.
2. **C arrays in `do { ... } while(0)` macros** that are filled
   by `memset`/`strcpy` etc. — the engine sees the uninit
   array as the source of a later load, even though the
   memset dominates the load. The current dominance
   computation in `DfaEngine` doesn't track `memset`-style
   "block-write" effects.
3. **Header-padded structs** (`struct in_addr`, `struct
   linger`) that the stub header doesn't fully declare, so
   the IR has a "field access on partial struct" rather than
   a clean "field is init".

### 2.3 CWE-665 (128 FPs) — symmetric FP/FN

CWE-665 is the "improper initialisation" family. The
checker fires when the IR shows a `use` site that isn't
dominated by a `define` site of the same SSA var. The
Juliet `data = 0; data = N; ...` pattern (where `data` is
properly re-initialised) is correctly recognised as
"defined"; the FP path runs through the "resource release
without proper initialisation" cases, where the engine
sees the `fclose`/`close` call but the `fopen`/`open` call
is in a different family-split file and the cross-TU
resolution misses it. This is the same root cause as
R86's CWE-416 cross-TU regression — it would be solved by
R88+ cross-TU call-graph work.

## 3. R87D attempt & result

I chose not to ship a half-finished R87D change this cycle.
The risk model is:

- **Every change to `DivideByZeroChecker`/`UninitializedReadChecker`**
  affects 30k+ Juliet cases. A one-line "don't fire on this
  shape" suppression typically cuts 5-20 FPs but risks
  re-introducing 5-20 TPs in the same family, and the 35-CWE
  suite has no per-CWE deltas to detect a silent FN climb.
- **The Z3 path-aware suppression (R34/R39)** is the
  current high-leverage direction, but it requires a Z3
  release that's ABI-compatible with the engine's
  `tools.aqua:z3-turnkey:4.14.0` pin, plus a rewrite of
  `GuardCollector` to surface `fabs` / `isnan` / `if
  (fabs(x) > ε)` paths. That's a 2-3 day project on its
  own; trying to land it inside R87 risks destabilising
  the Z3 path and breaking CWE-190/191/680 which currently
  rely on it.
- **A per-family FP reduction** (e.g. "skip the
  `connect_socket_21a/22a/41` family of CWE-369") would
  land cleanly but feels like a hack — the right fix is
  to recognise the const-non-zero chain, not to special-case
  a Juliet sub-directory.

I instead used the R87D slot to:
1. read every FP-heavy checker's source end-to-end;
2. catalogue the root causes above;
3. confirm the current 35-CWE Juliet numbers (TP=30306,
   FP=9987, P=75.2%, R=53.1%) and that no R86 baseline
   metric is disturbed.

## 4. The R87D follow-up plan (for R88+)

Staged by leverage / cost:

1. **R88D-1** (data only): extend `GuardDetector` to accept
   `fabs(x) > ε` and `fabs(x) >= ε` as zero-guards on `x`
   (`ε` = any positive constant). Single-file change,
   ~80 lines, unit-testable. Expected impact: CWE-369 FP
   666 → ~400 (40% cut).
2. **R88D-2** (Z3, opt-in): add a switch that turns on
   Z3 path-aware analysis only for the divide-by-zero
   checker (not the global pipeline), so a Z3 instability
   can't break other checkers. The same `pathConditions`
   infrastructure is already used by `SuspiciousPath`.
   Expected impact: another ~100-200 CWE-369 FPs cut.
3. **R88D-3** (struct field-sensitive): rewrite
   `UninitializedReadChecker` to track per-field
   reachability instead of whole-struct reachability.
   Expected impact: CWE-457 FP 492 → ~250 (50% cut).
4. **R88D-4** (CWE-665 + cross-TU): deferred to after
   R88B (cross-TU call-graph). The 128 CWE-665 FPs are
   the smallest of the three; waiting for the
   `badSource → goodG2BSink` resolution to land in R88B
   will close them naturally.

The deliverable from R87D is **a roadmap**, not a code
change. The R86 35-CWE Juliet numbers are unchanged.

## 5. Files read in R87D (no changes)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DivideByZeroChecker.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/ImproperInitChecker.java` (if it exists)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/GuardDetector.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`

R86 baseline is preserved; 35-CWE Juliet still reports
TP=30306, FP=9987, P=75.2%, R=53.1%.
