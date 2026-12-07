# Round 5-7 progress notes (2026-07-15)

## Round 5: Cross-function sink exposure propagation
- **Goal**: handle CWE134/CWE78 w32 chains (bad() -> badSink/badVaSink -> vsnprintf/system)
- **Changes**:
  - TaintChecker: new `SinkExposure` data class + `exposureByName` (static)
  - `tracesToParam` walks Assign/Cast chain
  - `deferredCandidates` + new `postPass` hook on `Checker`
  - `firstInit` flag prevents per-instance clobbering
  - `emittedFindingsFingerprint` de-dups cross-instance reports
  - sink-families.properties: added `vsnprintf`, `vprintf`, `vsnwprintf`, `wvsnprintf`
- **Result**: CWE134 480 -> 510 (+30 TP, 13.8% -> 14.7% Recall), CWE78 w32 partially up
- **Total**: 9599 -> 9629

## Round 6: UninitializedReadChecker MemberLoad/ExtractValue
- **Goal**: handle CWE457 single-struct family (struct_01..65b) which scored 0 TP
- **Changes**:
  - UninitializedReadChecker: added MemberLoad/ExtractValue patterns
  - Treat `data.intOne` (MemberLoad/ExtractValue) as uninit read when base is uninit
- **Result**: CWE457 292 -> 309 (+17 TP, 47.4% -> 50.2% Recall)
- **Total**: 9629 -> 9646

## Round 7 (rolled back)
- **Goal**: fix CWE415 12 FP by recognising `data = NULL` re-assign
- **Result**: no change in 12 FP (Juliet 65-family cross-TU badSink + goodG2BSink both
  register as first-free; heap model cannot distinguish them)
- **Verdict**: rolled back, no effect

## Next priorities
- CWE78 w32 285 FN (char_connect_socket_w32): sink is `_wspawnl` with `COMMAND_ARG3`
  macro reference to `data`; TAC builder doesn't substitute the macro at use site, so
  the IR shows `COMMAND_ARG3` as a separate TacVar never marked tainted
- CWE121/122 alloca family ~300 FN each (CWE193 char_alloca + CWE805 alloca)
- CWE78 w32 22a/22b cross-TU requires per-TU exposure (deferred)
