# R124 — TAINTED_SCALAR Check Capability

**Date:** 2026-07-28
**Branch:** R124 (in-progress → DONE)
**Author:** Mavis (mvs_ff021ce3a28a48fbbb3ce0dfe81807cb)
**vendor gap doc mapping:** `R120-TAINTED_SCALAR` (P0; rationale
in `vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md`).

## 1. Goal

The reference tool ships a dedicated **TAINTED_SCALAR** checker (also
documented as `TAINTED_SCALAR_ARRAY_INDEX` / `TAINTED_SCALAR_SIZE` /
`TAINTED_SCALAR_LOOP_BOUND`) that flags every use of a
taint-derived integer in a numeric-sensitive position. The
checker is the root-cause detector for several CWE
families:

- **CWE-129** — Improper Validation of Array Index
- **CWE-805** — Buffer Access with Incorrect Length Value
- **CWE-121** — Stack-based Buffer Overflow (when the size
  is user-controlled)
- **CWE-122** — Heap-based Buffer Overflow (when the size
  is user-controlled)
- **CWE-20** — Improper Input Validation (numeric branch)

Before R124, Fathom's `TaintChecker` (R5 baseline, the
`taint.sinks` family — `system` / `printf` / `popen` / ...)
covered **string-domain** taint flows only. A tainted
integer flowing into `malloc(n)` / `memcpy(dst, src, n)` /
`arr[i]` produced a TAINT_FLOW finding only when the
call's arg position happened to match a string-domain
sink, and even then the Fathom version was less precise
than the reference tool because the `taintDomainOf` strict mode
suppressed numeric-domain flows into string-domain sinks
(R89-6). The TAINTED_SCALAR check fills this gap.

## 2. Design

The TAINTED_SCALAR check is implemented as a
`TaintedScalarChecker` that extends `TaintChecker`. This
gives the new checker:

- The taint propagation in `TaintChecker#initFunction`
  (auto-taint of parameters, R89-6 strict-mode domain
  tracking, R91-3 cross-function constant propagation).
- The `taintedByFunction` per-function taint set.
- Access to `SinkFamilyRegistry` for the new
  `taint.scalar-sinks` family.

The new check is **purely a consumer** of the taint set:
it does not extend the propagation, does not add new
sources, and does not modify any TAC instruction. The
`TaintChecker` engine is unchanged; the new checker
just walks each function looking for tainted scalars in
scalar-sensitive positions and emits findings with its
own rule id (`TAINTED_SCALAR`).

### 2.1 Three TAINTED_SCALAR sink families

The check emits a finding in three cases, all of which
share the per-function taint set:

1. **Array index** — `ArrayLoad(_, _, index)` /
   `ArrayStore(_, index, _)` / `GetElementPtr(_, _,
   indices, _)` where `index` is a `TacVar` and the
   variable's name (`TacVar.toString()` = `name +
   "_" + version`) is in the tainted set.
   Maps to CWE-129 / CWE-805.

2. **Scalar-arg call** — `Call(_, fn, args)` to a callee
   in the new `taint.scalar-sinks` family with the
   position-mapped size / length / count argument in
   the tainted set. The default `taint.scalar-sinks`
   family covers: `memcpy`, `memmove`, `memset`, `memccpy`,
   `wmemcpy`, `wmemmove`, `wmemset`, `strncpy`, `strncat`,
   `wcsncpy`, `wcsncat`, `malloc`, `calloc`, `realloc`,
   `reallocarray`, `alloca`, `__builtin_alloca`,
   `strdupa`, `strndupa`, `_aligned_malloc`,
   `_aligned_realloc`, `operator new`, `operator new[]`,
   `getline`, `getdelim`, `read`, `recv`, `recvfrom`,
   `recvmsg`, `fgets`, `fread`, `readlink`. The size-arg
   position is encoded in a static map
   `SCALAR_ARG_INDEX` inside `TaintedScalarChecker`. For
   `memcpy(dst, src, n)` it is 2; for `malloc(n)` it is
   0; for `realloc(p, n)` it is 1. Maps to CWE-122 /
   CWE-121 / CWE-805 (root cause).

3. **Loop bound** — *not implemented in R124*. The
   detection of a tainted scalar in a `Branch` condition
   that drives a loop requires a per-function
   back-edge + header analysis, which is the subject of
   the **loop-phi nodes** R124+ candidate (see §5).

The check uses the existing `Finding.Kind.TAINT_FLOW`
kind (re-using the engine vocabulary to avoid a
`fathom-rules` enum change) but with a distinct rule id
`6f8a9b0c-1d2e-3f4a-5b6c-7d8e9f0a1b2c` (the
`RuleRegistry.Builtins.TAINTED_SCALAR` UUID), so
downstream consumers can route the findings to the
CWE-129 / CWE-805 / CWE-121 / CWE-122 bucket via the
rule-id standard mapping (cwe-129 / cwe-805 / cwe-121 /
cwe-122).

### 2.2 No `super.checkFunction` call

The new checker does **not** call
`TaintChecker#checkFunction` from its override. Two
reasons:

1. The legacy TAINT_FLOW scan is a separate concern; the
   `TaintChecker` instance, when registered alongside
   (`DefaultCheckerRegistry#all()`), emits the legacy
   findings on its own. The TAINTED_SCALAR check only
   emits the new kind.

2. `TaintChecker#checkFunction` calls
   `this.ruleIdForFinding()` virtually; if the
   `TaintedScalarChecker` override returned its own
   rule id, every legacy TAINT_FLOW finding emitted by
   the inherited code path would carry the
   TAINTED_SCALAR rule id, polluting the legacy
   output. Not calling `super.checkFunction` decouples
   the two emissions.

### 2.3 No tunnel-helper suppression

`TaintChecker#checkFunction` uses the
`isPassthroughWrapper` heuristic to skip in-pass
emissions for tunnel-helper bodies (Juliet
`badSink` / `goodG2BSink` / ...) because the
cross-function deferred-candidate mechanism relocates
the finding to the caller's call site. R124's
TAINTED_SCALAR check has no cross-function mirror yet
— it is purely intra-procedural. Suppressing the
in-pass finding in tunnel helpers would lose the local
OOB evidence, so the check fires inside helpers too.
The cross-function duplicate at the caller's call
site is a known trade-off; the R124+ candidate list
includes a future TAINTED_SCALAR exposure map to
match the legacy taint's cross-function mechanism.

## 3. Implementation

### 3.1 Files added

| File | Size | Role |
|------|------|------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintedScalarChecker.java` | ~16 KB | The new checker |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R124TaintedScalarCheckerTest.java` | ~17 KB | 11 unit tests |

### 3.2 Files modified

| File | Change |
|------|--------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | Added `protected Set<String> taintedSet(TacFunction)` accessor (small blast radius: the field stays `private`, the contract is the protected accessor). Changed `matchesAnyPrefix` from `private` to `protected` so the subclass can reuse the case-insensitive family lookup. |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java` | Added `Builtins.TAINTED_SCALAR` UUID `6f8a9b0c-1d2e-3f4a-5b6c-7d8e9f0a1b2c` and the `TAINTED_SCALAR` rule def (severity HIGH, CWE tags `cwe-129` `cwe-805` `cwe-121` `cwe-122`). |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` | Registered `TaintedScalarChecker.class` in `all()`; added `taintedScalarOnly()` for focused tests. |
| `fathom-dfa/src/main/resources/sink-families.properties` | Added the new `taint.scalar-sinks` family entry with 32 function names covering glibc + Win32 + C++ common cases. |

### 3.3 Zero IR / TAC / engine changes

R124 is a pure checker addition. The IR, the TAC
builder, the symbolic interpreter, the Z3 solver, and
the existing taint engine are all untouched. Only the
new checker, the new rule def, and the new sink family
were added; the only modifications to existing files
are the protected accessor and the registry wiring.

## 4. Test Coverage

`R124TaintedScalarCheckerTest` covers 11 cases:

| # | Test | Kind | Expected |
|---|------|------|----------|
| 1 | `taintedScalarAtArrayIndexFiresFinding` | array index | finding fires |
| 2 | `taintedScalarAtMallocSizeFiresFinding` | scalar-arg call | finding fires |
| 3 | `taintedScalarAtMemcpyCountFiresFinding` | scalar-arg call (arg 2) | finding fires |
| 4 | `taintedScalarAtReallocSizeFiresFinding` | scalar-arg call (arg 1) | finding fires |
| 5 | `constantSizeDoesNotFireTaintedScalarFinding` | negative (no taint) | no finding |
| 6 | `nonTaintedScalarAtArrayIndexDoesNotFireFinding` | negative (no taint) | no finding |
| 7 | `taintedScalarAtNonSinkCallDoesNotFireFinding` | negative (callee not in family) | no finding |
| 8 | `noTaintSourceMeansNoFinding` | negative (no source in TU) | no finding |
| 9 | `printfTaintIsNotTaintedScalarFinding` | negative (printf is string sink) | no TAINTED_SCALAR finding |
| 10 | `legacyTaintFlowStillFiresAlongsideTaintedScalar` | regression | 1 legacy + 0 TAINTED_SCALAR |
| 11 | `noFindingsWhenAllTaintSetsEmpty` | smoke (engine doesn't crash) | runs |

All 11 pass under the standard `mvn -pl fathom-dfa
test`. The full fathom-dfa suite (391 tests) runs
clean: 0 failures, 0 errors, 1 pre-existing skip
(`Z3SolverTest` — unrelated, R122 doc note).

### 4.1 Test design notes

- The tests use the **parameter-as-taint-source**
  pattern. The taint engine auto-taints function
  parameters unless the cross-function constant
  propagation proves a parameter has a definite
  constant value (R91-3). Parameters are the most
  reliable way to get a tainted variable into the
  per-function taint set in a unit test; using `recv`
  to write through a pointer is limited by the
  pre-existing aliasing-write limitation in the
  legacy taint engine (which R124 does not fix).
- The `tunnel` helper functions include an extra
  `p[0] = 1;` store to disqualify them from the
  legacy taint `isPassthroughWrapper` heuristic. A
  passthrough helper is exempted from auto-taint
  because the cross-function deferred mechanism
  relocates the finding to the caller's call site;
  the TAINTED_SCALAR check has no cross-function
  mirror, so we want the parameter to be auto-tainted
  inside the helper. The extra store is the minimal
  way to break the passthrough shape (any of
  Store / GEP / BinaryOp / Load / Branch / etc. would
  work; we use a benign self-store for clarity).
- The `legacyTaintFlowStillFiresAlongsideTaintedScalar`
  test uses `DefaultCheckerRegistry#all()` (not
  `taintedScalarOnly()`) to confirm the legacy taint
  path still runs alongside. The legacy taint finding
  is identified by the `fathom:` rule-id prefix that
  the engine's `ruleIdForKind` post-processor adds
  for null ruleIds of TAINT_FLOW findings.

## 5. R124+ Candidates (out of R124 scope)

| Candidate | Est. | Note |
|-----------|------|------|
| **Loop-bound detection** (R124-loop-bound) | 2-3d | Branch condition with tainted operand + back-edge to loop header. Requires loop header identification (currently no loop-phi nodes in TAC; back-edge analysis is the R118-7 / R120 workaround). |
| **Cross-function exposure map** (R124-cross-fn) | 1-2d | Mirror of the legacy taint's `exposureByName` for TAINTED_SCALAR. Lets a `tunnel_helper(int data)` that does `arr[data] = 1` report the finding at the caller's call site. Without this, Juliet badSink helpers double-report (once inside, once at the caller). |
| **Stricter GEP index classification** (R124-gep-strict) | 1d | The current GEP check accepts any non-numeric index; a stricter version would skip indices that are field offsets of a struct (`struct s { int a, b, c; }; s.x[i]` should not flag `s.x` as tainted). The current test corpus doesn't trigger this, but real-world code will. |
| **Wider sink family** | 1d | Add `memchr` / `memrchr` / `memmem` / `bsearch` / `qsort` to the family. The first two are search; the last two take a callback that the taint engine does not analyze. |

## 6. the reference tool Gap Doc Update

`vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` Phase 4
status table:

| reference checkers | R-round | Status |
|------------------|---------|--------|
| `R120-SARIF-OUTPUT` | R122 | DONE |
| `R120-DIFF-INCREMENTAL` | R123 | DONE (deferred by user, code preserved) |
| **`R120-TAINTED_SCALAR`** | **R124** | **DONE (this doc)** |
| `R120-MISRA-SUBSET` | R124+ candidate | TODO |
| `R120-ENCODING-EXT` | R125+ candidate | TODO |
| `R121-SIGMA-LIB-DETECT` | R126+ candidate | TODO |
| `R121-BUILD-CAPTURE` | R126+ candidate | TODO |
| `R121-CONNECT-SERVER` | R127+ candidate | TODO |

## 7. Key Learnings (paper notes)

- **"Taint engine as a service" pattern** — The
  TAINTED_SCALAR check consumed the taint set from
  `TaintChecker` without duplicating the propagation.
  This is the second consumer (after the legacy
  taint sink check itself) and validates the
  architecture's extensibility. Future checkers
  (e.g. tainted-format-string, tainted-path-segment)
  can plug in the same way.

- **"Finding.Kind reuse" trade-off** — Reusing
  `Finding.Kind.TAINT_FLOW` for the new check
  avoided a `fathom-rules` enum change, which would
  have required a coordinated rebuild of the
  reporter + main modules. The trade-off: the
  TAINTED_SCALAR findings share a `kind` with
  legacy taint findings, so consumers must filter
  by `ruleId` (or `standards` / CWE tags). A
  future round can add `TAINTED_SCALAR` to
  `Finding.Kind` if the consumer-side filtering
  burden becomes significant.

- **"Position-mapped arg lookup" > "taint.scalar-sinks name match"** — The name-match
  alone (function is in the family) is necessary
  but not sufficient; the size-arg position
  varies by callee (malloc = 0, realloc = 1,
  memcpy = 2, fgets = 1, getline = 1, ...). The
  static `SCALAR_ARG_INDEX` map encodes the
  per-callee position. Future rounds can move
  this to the rule's `rules.properties` for
  project-specific overrides.

- **"Passthrough helper auto-taint exemption"** —
  The legacy taint's `isPassthroughWrapper`
  heuristic exempts parameters from auto-taint
  in single-call helpers, because the
  cross-function mechanism relocates the finding
  to the caller's call site. R124's TAINTED_SCALAR
  check has no cross-function mirror, so it
  fires inside helpers (no exemption). This is a
  known trade-off; the R124+ cross-function
  exposure map is the principled fix.

- **"Test pattern: parameter as taint source"** —
  The pre-existing taint engine does not
  propagate through pointer-aliasing writes
  (i.e. `recv(s, (char*)&data, n); ...; data;`).
  This is a long-standing limitation, not a
  R124 bug. The cleanest unit-test pattern is to
  pass the tainted value as a function parameter
  (parameters are auto-tainted, so the receiving
  function has the taint set populated without
  needing pointer-aliasing reasoning).

## 8. Verification

```
$ mvn -pl fathom-dfa test
[INFO] Tests run: 391, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

(The single skip is `Z3SolverTest` — pre-existing
unrelated, per the R122 doc note.)

11 new R124 tests pass. The 380 pre-existing tests
continue to pass (0 regressions). The legacy
`TaintChecker` and its integration tests
(`R91TaintCheckerIntegrationTest`, `R90ReverseTaintTest`,
`R89TaintDomainTest`, `TaintCheckerContextSensitiveTest`,
`TaintRuleCheckerTest`) are all unaffected.

## 9. Diff Summary

- 4 new files: `TaintedScalarChecker.java` (16 KB),
  `R124TaintedScalarCheckerTest.java` (17 KB), this
  doc, and the `taint.scalar-sinks` family entry in
  the existing `sink-families.properties`.
- 3 modified files: `TaintChecker.java` (protected
  accessor + protected `matchesAnyPrefix`),
  `RuleRegistry.java` (new UUID + rule def),
  `DefaultCheckerRegistry.java` (registration).
- 0 IR / TAC / engine changes.
- +11 unit tests; 0 regressions.
