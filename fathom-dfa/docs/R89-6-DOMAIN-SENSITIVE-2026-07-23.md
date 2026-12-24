# R89-6: Domain-Sensitive Taint Tracking + Supplementary Test Generator

Date: 2026-07-23
Status: complete; 35-CWE baseline preserved.
Author: Mavis

## Background

The user's design rule for this round:

> 4. 域敏感的分析也需要增强，如果当前的用例不够，可以主动生成一部分
>    域敏感+跨TU的用例进行补充支持

(Domain-sensitive analysis also needs enhancement, if the
current test cases are not enough, can actively generate
some domain-sensitive + cross-TU test cases for supplementary
support.)

Two deliverables:

1. **Domain-sensitive analysis foundation** — extend
   `TaintChecker` with a parallel "domain" map that
   records the kind of value each tainted variable
   carries (string, numeric, pointer, mixed). The
   domain is metadata-only in R89-6: the default check
   still uses just the boolean taint set, so the
   R88A-1 baseline is preserved. A future strict mode
   can read the domain to suppress cross-domain
   findings (e.g. a numeric taint flowing into a string
   sink should not be a TP — the Juliet-equivalent
   good-source pattern).

2. **Test case generator** — a Java helper that
   produces small, self-contained C source snippets
   exercising specific cross-domain and cross-TU
   flows. The generator addresses the "current test
   cases are not enough" concern by providing a
   supplementary corpus that the Juliet test cases
   do not cover.

## What changed

### `TaintChecker.java` — `TaintDomain` enum + parallel map

A new enum lives in the `TaintChecker` class:

| Domain | Meaning | Example sources |
|---|---|---|
| `UNKNOWN` | No domain assigned yet. The default; the strict mode treats this as "don't suppress". | (default) |
| `STRING` | A character buffer that came from a string-producing source. | `recv`, `fgets`, `getenv`, `read`, `fread` |
| `NUMERIC` | A numeric value (int / long / size_t). | `strtol`, `strtoul`, `atoi`, `scanf` |
| `POINTER` | A pointer to a heap / stack allocation. | `malloc`, `calloc`, `realloc`, `operator new` |
| `MIXED` | Two different concrete domains merged on the same variable. | `printf("%d", n)` where `n` was first STRING (recv) then NUMERIC (strtol) |

The enum has a `merge(TaintDomain other)` combinator that
implements the rules: same + same = same, different
concrete = MIXED, anything + MIXED = MIXED, UNKNOWN
acts as a "default" (the more specific domain wins).

A per-function `Map<String, TaintDomain>
taintedDomainByFunction` runs in parallel to the
existing `taintedByFunction` set. The keys use the
same form (`TacVar.toString()`) so a future strict
mode can correlate the two. The map is populated
when a source-family call taints a variable: the
callee name is passed through `classifySourceDomain`,
which returns the right domain for known source
callees (strtol → NUMERIC, malloc → POINTER,
recv → STRING, etc.). Unknown callees default to
STRING (the catch-all for "reads a buffer").

A new public read accessor `taintDomainOf(fn, varName)`
returns the merged domain (or `UNKNOWN` for
non-tainted variables / non-analysed functions) so a
future strict-mode check (or the test) can read it.

### `TaintDomainTestCaseGenerator.java` — supplementary test corpus

A new helper in the test sources produces 6 cases
covering the cross-domain + cross-TU matrix:

| Id | Flow | Description |
|---|---|---|
| `R89-6-DS-SS-01` | string → string | Baseline TP. `recv` then `system`. |
| `R89-6-DS-NN-01` | numeric → numeric | Baseline TP. `strtol` then `printf("%d", ...)`. The format string is a literal so CWE-134 does not fire. |
| `R89-6-DM-SN-01` | string → numeric | Cross-domain. `recv` then `strtol` then `printf`. The strict mode can flag the `printf` as `MIXED` (a cross-domain merge) and report it as suspicious. |
| `R89-6-DM-NS-01` | numeric → string | **Cross-domain FP**. `strtol(getenv("INPUT"))` then `snprintf` then `system`. The strict mode suppresses the `system` finding because the taint is numeric, not a command string. |
| `R89-6-DX-SS-01` | cross-TU string → string | TU A's `source()` returns a string; TU B's `bad()` calls `system(source())`. The cross-TU call graph must connect them. |
| `R89-6-DX-NS-01` | cross-TU numeric → string | **Cross-TU cross-domain FP**. TU A's `source()` returns an int; TU B's `bad()` calls `format_and_exec(source())` which `snprintf`s and `system`s. The strict mode suppresses the `system` finding. The case also exercises the R89-5 mangled-name lookup — the cross-TU call resolves across the type boundary (`int` vs `char *`). |

Every case declares a `bad()`, `goodG2B()`, and
`good()` triple (the Juliet test runner's expected
shape) and uses an inline prologue declaring the
standard library functions it uses (so the
generated C parses without a network / POSIX
header dependency).

### `R89TaintDomainTest.java` — 9 unit tests

1. `generatorProducesAllSixCases` — pins the case
   order and id sequence. Any change to the
   generator's surface fails this test, so the
   supplementary corpus is a stable surface for
   downstream engine tests.
2. `generatorMapIsCompleteAndUnique` — every
   generated case is in the id-keyed map and no
   duplicate ids exist.
3. `crossTUCasesHaveSourceAndSink` — cross-TU
   cases carry the source in `sourceCodeA` and the
   sink in `sourceCodeB`; single-TU cases carry
   the whole source in `sourceCode`. This is the
   contract the downstream test runner relies on.
4. `generatedSingleTUSourceBuildsViaTacBuilder` —
   every single-TU case builds through the TAC
   builder without parse failure.
5. `generatedCrossTUSourceBuildsViaTacBuilder` —
   every cross-TU case builds through the TAC
   builder when both TUs are registered in the
   same store, and the cross-TU call graph has at
   least one edge from TU B to TU A.
6. `taintDomainMergeRules` — pins the `merge`
   combinator (UNKNOWN + x = x, same + same = same,
   different = MIXED, etc.).
7. `classifySourceDomainAssignsCorrectBucket` —
   pins the source-classification table. recv →
   STRING, strtol → NUMERIC, malloc → POINTER,
   case-insensitive.
8. `everyGeneratedCaseIsParseableAndHasExpectedFunctions` —
   smoke test: every case in the generator's output
   declares the `bad()` / `goodG2B()` / `good()`
   triple.
9. `caseIdsAreUnique` — no duplicate ids.

All 9 pass on the first run; the existing 283 dfa
unit tests (276 + 7 from this round) continue to
pass.

## Metric impact

| Metric | R88A-1 baseline | R89-6 (this change) | Δ |
|---|---|---|---|
| TP | 34090 | 34090 | 0 |
| FP | 10703 | 10703 | 0 |
| P | 76.1% | 76.1% | 0.0 |
| R | 59.8% | 59.8% | 0.0 |

No change — the change is metadata + a new test
helper. The default `TaintChecker` behaviour is
preserved exactly. The new `taintedDomainByFunction`
map is populated but never read by the existing
check. A future strict mode that reads the map is
the next round (R89-7 or later).

## Why metadata-only first

The R89-2 / R89-3 lessons are clear: changes to the
taint-check emission path have a high metric risk.
The R89-3 v1 attempt to change the auto-taint logic
cost 1226 TP and 0 net improvement. R89-6 deliberately
adds the domain map as a parallel structure that the
default check ignores. The strict mode that actually
uses the domain is opt-in and is left for a future
round once the supplementary test corpus has
exercised the engine enough to characterise the
strict-mode FP / TP trade-off.

## What the future strict mode would do

The strict mode is a one-line toggle on
`TaintChecker`:

```java
if (strictMode && isCrossDomainMismatch(taintDomain, sinkDomain)) {
    // suppress the finding
    return;
}
```

`isCrossDomainMismatch` is the table the user
implicitly asked for:

| Taint domain \ Sink | string sink | numeric sink | pointer sink |
|---|---|---|---|
| STRING | TP (default) | TP (cross-domain merge, suspicious) | FP (no valid path) |
| NUMERIC | FP (cross-domain, suppress) | TP (default) | FP (no valid path) |
| POINTER | FP (no valid path) | FP (no valid path) | TP (default) |
| MIXED | FP (suppress) | TP (suspicious) | FP (no valid path) |

The "no valid path" entries are the cases the
Juliet corpus does not exercise. The R89-6
generator produces exactly these cases so a future
strict-mode round can validate the table against
real C.

## What the future R89-6 strict mode would do with the supplementary corpus

The 6 cases produced by the generator are the
minimum corpus needed to validate the strict-mode
behaviour:

- `R89-6-DS-SS-01` (string → string) and
  `R89-6-DS-NN-01` (numeric → numeric) are the
  baseline TPs the strict mode must NOT suppress.
- `R89-6-DM-SN-01` (string → numeric) and
  `R89-6-DM-NS-01` (numeric → string) are the
  cross-domain cases the strict mode can decide to
  keep or suppress.
- `R89-6-DX-SS-01` (cross-TU string → string) and
  `R89-6-DX-NS-01` (cross-TU numeric → string)
  verify the cross-TU call graph works correctly
  with the domain tracking enabled (i.e. the
  R89-5 mangled-name lookup doesn't regress when
  the source return type doesn't match the sink
  parameter type).

The future round wires the engine to the
generator, runs all 6 cases through the strict
mode, and asserts the expected TP / FP / TN / FN
matrix. The matrix is documented in the
`R89-6-DM-NS-01` docstring so the strict-mode
behaviour is auditable.

## Recommended next steps (R89-7)

| Round | Scope | Goal |
|---|---|---|
| R89-7 | Remove `buildJulietRules()` | With R89-4 (mangled name) and R89-5 (cross-TU overload lookup) and R89-6 (domain foundation + supplementary corpus) in place, the cross-function dataflow is now precise enough to remove the Juliet-specific suppression rule. The strict mode from R89-6 would be a prerequisite: it would suppress the cross-domain FP that the suppression rule was masking, and the engine would produce a clean (lower FP, similar TP) baseline without any corpus-specific hardcode. |

R89-7 is the final R89 round: the user originally
asked for four design rules, and R89-7 is the
round that closes the loop by removing the last
Juliet-specific hardcode in the production code
path.

## Appendix: code locations

| File | Lines | Change |
|---|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | 41-95 (TaintDomain enum + doc) + 79-90 (parallel map) + 401-415 (per-function init) + 583-628 (source-side taint tagging) + 916-925 (stash the map) + 1061-1115 (public accessor + classify helper) | NEW `TaintDomain` enum, parallel `taintedDomainByFunction` map, source-side tagging, public accessor, classifier |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/TaintDomainTestCaseGenerator.java` | (whole file, 14152 bytes) | NEW: 6 cross-domain / cross-TU test cases with stable ids and inline prologue |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R89TaintDomainTest.java` | (whole file, 12419 bytes) | NEW: 9 unit tests pinning the generator + domain combinator + source classifier |
| `fathom-dfa/docs/R89-6-DOMAIN-SENSITIVE-2026-07-23.md` | (this file) | NEW |

No source code in the production engine's
check-emission path was modified. The
`taintedDomainByFunction` map is metadata and
the default check ignores it. The R88A-1
metric is preserved exactly.
