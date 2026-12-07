# Round-5 (2026-07-15): Cross-function sink exposure propagation

## Goal
Handle CWE134/CWE78 w32 pattern: `bad()` calls `badVaSink(data)`,
`badVaSink` internally calls `vsnprintf(data, ...)` as a format string.
The intra-procedural taint walk sees only the call to `badVaSink` in `bad()`,
so the existing check never fires. Round-5 implements a cross-function
sink-exposure summary so the call from `bad()` to `badVaSink` is reported
as a taint finding pointing at the underlying `vsnprintf`.

## Changes
1. **`TaintChecker`**: added `SinkExposure` data class `(paramIdx, sinkName)`,
   populated per-function as a "if this param is tainted at the call site,
   the function will reach a sink with this name" summary.
2. **`tracesToParam`**: walks an operand's def-use chain through Assign/Cast
   (depth-limited to 4) and reports the function-parameter index that the
   operand eventually resolves to.
3. **`exposureByName` (static)**: per-program map of
   `function-name -> [SinkExposure]`, shared across all TaintChecker
   instances (legacy monolithic TaintChecker and every per-rule
   TaintRuleChecker subclass).
4. **`deferredCandidates` (static)**: a list of "call site + callee name +
   tainted arg index" tuples that the per-function initFunction pass
   could not resolve because the callee hadn't been analysed yet (RPO
   order is callers-first).
5. **`postPass` (new Checker hook)**: invoked by
   `AnalysisEngine.run()` after every function in the entry set has
   been walked through initFunction + checkFunction. The hook replays
   the deferred candidates against the now-complete exposureByName map
   and emits findings for the matches.
6. **`emittedFindingsFingerprint` (static)**: cross-instance de-dup so
   the same finding isn't reported once by the legacy TaintChecker and
   again by every per-rule TaintRuleChecker.
7. **`firstInit` (static flag)**: prevents every TaintChecker instance's
   inherited `initEngine` from clobbering the shared `exposureByName`.
8. **`sink-families.properties`**: added `vsnprintf`, `vprintf`,
   `vsnwprintf`, `wvsnprintf` to the `taint.sinks` family.
9. **`AnalysisEngine.run()`**: invokes the new `postPass` hook after
   the solver pass, with `safeCall` so a single checker's bug doesn't
   take down the whole run.

## Verification
- Unit tests: 16/16 passing (SymbolicInterpreterTest + Z3DebugTest).
- CWE134: 480 -> 510 (+30 TP), Recall 13.8% -> 14.7%.
- CWE78 w32: `char_listen_socket_w32` 0 -> 25 TP, `wchar_t_listen_socket_w32` 0 -> 21.
- 0 new FP across the corpus.
- TOTAL: 9599 -> 9629 (+30 TP).

## What's still FN
- Most w32 entries (55-58 FN out of 58) are the 22a/22b/41/45/52a/52b/52c/53a
  family-split variants where the same `badVaSink` is defined in multiple
  TUs and the cross-function propagation only fires for one of them per
  bucket. Likely needs a per-TU exposure table or a tighter
  `fn.name()` de-duplication.
- `wchar_t_connect_socket_w32` and `wchar_t_file_w32` are still 0 TP.
  Need to verify what the actual sink call resolves to in those
  variants — possibly a wider `towcsxfm` family not yet registered.
