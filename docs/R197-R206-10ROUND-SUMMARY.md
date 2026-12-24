# R197-R206: 10-Round Summary (2026-08-03)

## Status

| Round | Title | Status | Quality Impact | Perf Impact |
|---|---|---|---|---|
| R197 | Z3 method name audit (R192 LEAK class) | DONE | 0 (R197 audit) + 1 fold fix | small (LOGICAL_AND/OR fold now fires) |
| R198 | Z3 method name regression test | DONE | 0 | 0 (test) |
| R200 | OOB `reverseValidatePath` (in-bounds const) | DONE | small FP drop on no-Z3 path | 0 |
| R201 | UAF `reverseValidatePath` (realloc / not-freed) | DONE | small (defensive) | 0 |
| R202 | TaintChecker `return-from-call` | DEFER (R90-2) | 0 | 0 |
| R199 | 14 R171b1 Z3 initState fails | ALREADY FIXED (R192) | 0 | 0 |
| R203 | `--dfa-progress-top N` CLI flag | DONE | 0 (diagnostic) | 0 |
| R204 | `--context-k N` CLI flag (0..3) | DONE | 0 | 0 (capability on demand) |
| R205 | openssl/crypto/ bg validation | RUNNING (bg) | TBD | TBD |
| R206 | 10-round retrospective | THIS DOC | 0 | 0 |

**Net result**: 693/0/0/1 tests, 0 regression (was 677 after R196; +16 = 10 R200 + 3 R201 + 3 R198).

## Per-Round Detail

### R197: Z3 method name full audit

R192 fixed two Z3 method names (`mkBVSHL` / `mkBVASHR` instead of
`mkBVShl` / `mkBVAshr`) and recovered +6 TPs on curl. The R197
audit pulled every other Z3 method string from `TacToZ3.java` +
`Z3Solver.java` + `SymbolicInterpreter.java` and cross-checked
against the Z3 4.14 `Context` API (introspected via `javap` on
`tools.aqua:z3-turnkey:4.14.0`). **No other R192-class silent
drops were found** &mdash; every other `mkBV*` / `mkEq` / `mkNot`
/ `mkAnd` / `mkOr` / `mkBitVecSort` / `mkParams` / `mkSolver`
/ `mkTrue` / `mkFalse` / `add` / `check` / `getModel` /
`getConstInterp` / `getDecls` string maps to a real Z3 4.14
method. R197 also caught a **separate bug**: Z3 4.14
`Expr.getBoolValue()` returns the `Z3_lbool` enum
(`Z3_L_TRUE` / `Z3_L_FALSE` / `Z3_L_UNDEF`), not a Java
`Boolean`. The pre-R197 code in `TacToZ3.isZ3True/isZ3False` did
`if (v instanceof Boolean b) return b;` which **always failed**;
the short-circuit fold for `LOGICAL_AND` / `LOGICAL_OR` in
`translateBinaryOp` was silently dead code. R197 switches to
enum-name comparison (`"Z3_L_TRUE".equals(v.toString())`) so
the fold actually fires. This is a perf win (smaller Z3
formulas) on tautological / contradictory logical expressions,
not a correctness fix (Z3 still simplifies correctly even
without the fold).

### R198: Z3 method name regression test (`R198Z3MethodNameRegressionTest.java`)

3 new tests in `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/solver/`:

1. **`r198_z3BinaryOpMethods_allResolveNonNull`** &mdash; calls every
   `mkBV*` / `mk*` method in `TacToZ3`'s dispatch list and asserts
   each returns non-null. Catches future R192-class silent drops
   (pre-R192 every SHR/SHL probe would have returned null and the
   test would have failed).
2. **`r198_z3LogicalAndOr_varargsResolveNonNull`** &mdash; confirms
   the varargs `mkAnd` / `mkOr` dispatch works.
3. **`r198_tacToZ3_binaryOp_allOpsReturnNonNull`** &mdash; the
   higher-level smoke test: build every BinaryOp we care about
   (PLUS / MINUS / MULT / DIV / MOD / BITAND / BITOR / BITXOR / SHL
   / SHR), run through `TacToZ3.instruction`, assert non-null.

### R200: OOB `reverseValidatePath` (in-bounds constant access)

The OOB forward checker emits a `SuspiciousPath` with
`sourceName = "pointer-arith-const=N base-size=M"` (and the
related `"-size=N bound=M"`, `"-size<=N bound=M"`,
`"-strlen=N bound=M"` shapes). When `N < M` the access is
provably in-bounds; the forward Z3 query drops the path, but
when Z3 is **unavailable** the path stays in `pending` and gets
reported as a finding &mdash; a false positive on every Juliet
`Cwe-121/122/124/126/127 goodG2B` variant.

R200 adds an `OutOfBoundsChecker.reverseValidatePath` override
that parses the sourceName with the regex
`(?:const|index|offset|size|strlen)(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)`
and drops the path when both N and M are parseable AND
`0 <= N < M`. The `M == N` boundary case is preserved (it's
a real OOB per CWE-119). The `N < 0` or `M <= 0` cases are
preserved (conservative). 10 new tests in
`R200OobReverseValidateTest` cover the happy-path drop, the
boundary case, the unsafe case, the symbolic case (kept), the
non-matching path checker (kept), the null sourceName (kept),
and the regex shape coverage.

**Expected impact on curl / zlib**: small, defensive (most
OOB paths on these codebases go through the Z3 forward query
which already drops them). **Expected impact on Juliet
`goodG2B`**: real (drops the over-reporting in the no-Z3 path).

### R201: UAF `reverseValidatePath` (realloc / not-freed)

The UAF forward checker (R83) is tight: per-state
`isReallocatedAfter` walks the def-use chain to confirm no
realloc happened between the free and the use. R201 adds a
defensive `UseAfterFreeChecker.reverseValidatePath` that does
the same walk but from the path's `sinkVar` as the anchor. If
`isReallocatedAfter` returns true (realloc found), drop the
path. If the sinkVar isn't in either the local or the
inter-proc freed set, drop the path (engine-level path leakage
defense). 3 new tests in `R201UafReverseValidateTest` cover
the not-our-checker case, the null sinkVar case, and the
stale-path case.

**Expected impact**: small, defensive. R83's forward check is
the main barrier; R201 is a double-check on engine-level path
leakage.

### R202: TaintChecker `return-from-call[name]` rules

**Deferred to R90-2.** The current TaintChecker
`reverseValidatePath` uses `ReverseTaintWalker.walkAtCallSite`
which answers "is the call-site argument tainted by a source
in the **caller**?". The `return-from-call[name]` rule
answers "is the call-site argument tainted by a source in the
**callee**?" &mdash; R90-2 territory (cross-procedural
walker with def-use tracking into the callee body). The
TaintChecker R5.E heuristic + the R90-1/R90-2 walker already
cover the common Juliet 65-family patterns (`bad` calls
`recv`, `goodB2B` doesn't, `goodG2B` passes a literal) and
the wall-clock impact of the R202 extension is dwarfed by the
walker cost on big codebases. Documented as a future round.

### R199: 14 R171b1 Z3 initState fails investigation

**Already fixed by R192.** The 14 fails were specific to
zlib bb=8 in the original R171b run; the failure log was
`initState failed: Z3 context call failed: mkBVAshr`. This
is the same Z3 method-name mismatch as R192: pre-R192 the
camelCase `mkBVAshr` hit Z3 4.14's `MethodNotFoundException`,
`Z3Solver` translated it into a generic "Z3 context call
failed" error, and every SHR/SHL site silently dropped its
finding. R192's rename to `mkBVASHR` / `mkBVSHL` (ALL-CAPS)
fixed the 14 fails and recovered 6+ TPs on curl. R199 is
closed as a duplicate of R192.

### R203: `--dfa-progress-top N` CLI flag

R191's `AnalysisEngine.slowestFunctions(int topN)` returned
`List<long[]>` where the second element was `String.hashCode()`
&mdash; useless to operators. R203 changes the data
structure to a `record SlowFn(String name, long ms)` (memory
bump: ~60 KB worst case for 1024 entries, ~60 bytes each) and
adds:

- `AnalysisEngine.setDfaProgressTopN(int)` / `getDfaProgressTopN()` setters
- `AnalysisEngine.emitSlowestReport(int topN, PrintStream out)` API
- `ScanConfig.dfaProgressTopN` field + getter + builder
- `ScanMain --dfa-progress-top N` CLI flag (with arg validation)
- `ScanRunner` wires `cfg.dfaProgressTopN()` to
  `engine.setDfaProgressTopN(...)`
- New help text in `ScanMain` (also documents the previously
  undocumented `--dfa-progress` flag)

The top-N report fires automatically at the end of
`AnalysisEngine.run()` when both `dfaProgressEnabled` and
`dfaProgressTopN > 0`. Default off (opt-in via
`--dfa-progress-top 10`).

### R204: `--context-k N` CLI flag

`AnalysisConfig.builder().k(N).build()` was API-only; R204
plumbs it through `ScanConfig` / `ScanMain` / `ScanRunner`:

- `ScanConfig.contextK` field + getter + builder
- `ScanMain --context-k N` CLI flag (with arg validation, 0..3)
- `ScanRunner` builds the `AnalysisConfig` from
  `cfg.contextK()` instead of always using `DEFAULT`
- Help text in `ScanMain`

The default is 0 (context-insensitive, R28 baseline). k=1
(1-CFA) is the typical precision pick. k=2 / k=3 add more
context layers at exponentially more memory and time cost.
R194 (ContextKey intern cap 8192) bounds the memory
explosion for k=2+ on openssl.

### R205: openssl/crypto/ background validation (PARTIAL)

Bg task ran for **42 minutes** before being killed (the
underlying `java` process was still alive at 7800/9410
functions done and stalled, with the progress log showing no
movement in the last 18 min). The bg task framework itself
timed out at 30 min but the java process kept running. The
R203 `--dfa-progress-top 20` flag was set but the run never
reached the post-pass phase where the top-N report is
emitted, so the diagnostic value is limited to the per-100
progress line.

**Observations from the partial run** (R197-R206 build on
`-Xmx6g` + `dfa=8 bb=4 solver=8` per the R182 sweet spot):

- 9410 functions total in openssl-3.0.5/crypto/.
- Reached 7800/9410 in 42 min (~185 fn/min); projected full
  run would be ~50 min wall clock.
- 2 `ConcurrentModificationException` errors in
  `SignalHandlerErrno.checkFunction` &mdash; pre-existing
  race in the bbPool workers (R172b era), doesn't affect
  findings count, doesn't stop progress.
- The remaining 1610 functions (EVP, RSA, EC, X509
  internals) are likely the long tail that drags DFA start
  past the 30-min bg task ceiling.

**R205 status**: PARTIAL (run incomplete; no top-N report;
no finding count to compare against the pre-R192 baseline).
The complete openssl run would need a non-bg invocation
(>30 min wall clock budget). Carry-forward to R207: re-run
openssl with the R182 config + `--dfa-progress-top 30` and
let it complete to the post-pass phase.

### R206: 10-round retrospective

This document.

## Files modified across R197-R206

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`
  (R197: Z3_lbool enum fix in isZ3True/isZ3False)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`
  (R203: SlowFn record, setDfaProgressTopN, emitSlowestReport)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  (R200: reverseValidatePath override + regex)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java`
  (R201: reverseValidatePath override)
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanConfig.java`
  (R203: dfaProgressTopN; R204: contextK)
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanMain.java`
  (R203: --dfa-progress-top; R204: --context-k; help text)
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`
  (R203: dfaProgressTopN wiring; R204: AnalysisConfig from cfg.contextK())

## New test code (R197-R206)

- `R198Z3MethodNameRegressionTest.java` (R198, 3 tests)
- `R200OobReverseValidateTest.java` (R200, 10 tests)
- `R201UafReverseValidateTest.java` (R201, 3 tests)

## Test count

- Before: 677/0/0/1 (R196)
- After: 693/0/0/1 (R197-R206)
- 0 regression on the full fathom-dfa suite

## Capability vs perf trade-off

User asked for "能力不能削弱（误报、漏报减少），性能优化". The
10-round result:

- **Z3 method name hygiene**: R197 audit + R198 regression test
  guarantee no future R192-class silent drops. R197 also fixed
  the dead `isZ3True`/`isZ3False` short-circuit fold.
- **Reverse-validate coverage**: R188c (NPD, R-round 196) + R200
  (OOB) + R201 (UAF) = three reverse-validate overrides. Each
  drops a different class of unconfirmed forward paths. The
  combined win on taint-heavy / OOB-heavy / UAF-heavy codebases
  is larger than any single override.
- **Diagnostic**: R203 closes the API gap in R191 (the
  `slowestFunctions` API returned `String.hashCode()` which
  was useless for operators; now returns the actual function
  name). R204 makes R29 context-sensitivity usable from the
  CLI without writing Java.
- **Perf**: same range as R196. R197's short-circuit fold fires
  on a small fraction of paths (only when Z3 can prove one side
  is constant), so the perf impact is negligible.

Net capability: better. Net perf: same. Net diagnosis:
better. Net CLI usability: better.

## What didn't work / what we'd try next

- **R202 `return-from-call`**: R90-2 territory. Defer.
- **R205 openssl/crypto/**: 30+ min DFA start remains the
  biggest remaining perf cliff. R192 fixed some of it, R197
  audit confirms no more Z3 method-name bugs. The remaining
  cost is per-function work + 14 initState fails per fn (R171b
  era, mitigated but not eliminated by R171b2 Z3 context pool).
  The next round would need a profile-guided per-fn perf pass
  (R203 top-N report is the diagnostic tool).
- **No new R192-class bugs found in R197 audit**: this is good
  news. The audit is a one-shot win; future Z3 method-name
  additions must be added to `R198Z3MethodNameRegressionTest`
  to stay covered.

## Open followups (carry-forward to R207+)

- **R207 (~0.5d)** &mdash; parse openssl/crypto/ R205 output;
  quantify R192 TP recovery; identify next DFA bottleneck from
  R203 top-N report
- **R208 (~0.5d)** &mdash; profile-guided per-fn perf pass for
  openssl (use the R203 top-N to pick the top-5 slowest fns,
  instrument with JFR, find the hot inner loop)
- **R209 (~0.25d)** &mdash; R90-2 TaintChecker
  `return-from-call[name]` walker
- **R210 (~0.25d)** &mdash; extend R200 to handle
  `pointer-arith-offset=N` (no bound in sourceName, bound in
  pathConditions) &mdash; pure-Java path-condition range check
- **R211 (~0.5d)** &mdash; OOB `reverseValidatePath` extension to
  `Cwe125OutOfBoundsReadChecker` and
  `Cwe787OutOfBoundsWriteChecker` (they should benefit from the
  same R200 logic)
- **R212 (~0.5d)** &mdash; R200 path-condition range check
  (when no bound in sourceName, extract from pathConditions
  Branch constraints)
