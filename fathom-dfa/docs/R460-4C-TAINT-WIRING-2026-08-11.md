# R460-4c — Taint framework wiring (sanitizers, propagators, sources) — 2026-08-11

## Status
**SHIPPED.** 6/7 shadow report patterns pass. The 1 failure is the L2 cross-fn gap (TaintedHelper → TaintedCaller taint back-propagation), documented as future work for R460-4d.

## What was done
Extends the R460-4b conservative shadow mode with the
three wiring pieces that real Juliet CWE-78 patterns
need:
1. **Sanitizers** — `realpath`/`canonicalize_file_name` reset taint
2. **Propagators** — `strcpy`/`strcat`/`memcpy`/`sprintf`/`sscanf` propagate taint through their args
3. **Sources** — `TaintSourceScanner` reads `taint.sources` family and seeds `paramInit`

## Files

| File | Type | Bytes | Description |
|------|------|------:|-------------|
| `dataflow/TaintFlowTransfer.java` | NEW main | 14953 | Refactored to accept sanitizer set + propagator map; default propagators for strcpy/strcat/memcpy/memmove/strncpy/sprintf/snprintf/vsprintf/vsnprintf/sscanf/fscanf |
| `dataflow/TaintSourceScanner.java` | NEW main | 7701 | Scans a function for taint source calls; produces paramInit map |
| `dataflow/R460TaintFlowTransferTest.java` | UPDATE | 11835 | +10 tests for propagators and sanitizers (28 total) |
| `dataflow/R460TaintSourceScannerTest.java` | NEW test | 9134 | 9 tests for source detection |
| `dataflow/R460TaintCrossFnTest.java` | NEW test | 12479 | 3 cross-function tests on Juliet patterns |
| `dataflow/R460TaintShadowReportTest.java` | NEW test | 13039 | 7-pattern shadow report on Juliet CWE-78 |

## Test counts
- R460TaintFlowTransferTest: 28 / 28 (was 18, +10 propagator/sanitizer)
- R460TaintSourceScannerTest: 9 / 9 (NEW)
- R460TaintCrossFnTest: 3 / 3 (NEW)
- R460TaintShadowReportTest: 6 / 7 patterns pass (NEW)
- R460TaintShadowTest: 6 / 6 (unchanged)
- R460TaintShadowJulietTest: 3 / 3 (unchanged)
- R460 framework total (R460-1 through R460-4c): **79 / 80** (1 known gap)
- Full module: 977 / 977 (3 skipped, pre-existing)

## Shadow report (R460-4c Step 5)

```
[PASS] P1 CWE78_01 recv->execlp: src → execlp via single function
[PASS] P3 CWE78_41 memcpy propagator: src → memcpy → dst → execlp
[PASS] P4 CWE78_45 strcat propagator: buf1 (recv) + strcat → buf1 (kept taint) → execlp
[PASS] P5 CWE78_G2B literal source: data = "ls" → execlp (CLEAN)
[PASS] P6 CWE78 sanitized (realpath): recv → realpath (sanitized) → execlp (CLEAN)
[PASS] P7 CWE78 sscanf propagator: buf (recv) → sscanf → cmd → execlp
[FAIL] P2 CWE78_22 badSource helper: cross-fn flow (L2) not wired

Summary: 6/7 passed
```

## What's wired

### Sanitizers
- `SanitizerSet` (new class): set of function names; `isSanitizer(calleeName)` strips `_N` SSA suffix and `_` suffix
- Default sanitizers: `realpath`, `canonicalize_file_name`, `PathCanonicalize`, `GetFullPathName` (from `path-sanitizers` family in `sink-families.properties`)
- Wiring: when a call's callee is a sanitizer, the propagator sets all arg facts to `CLEAN` and the call's target to `CLEAN`

### Propagators
- **strcpy(dst, src)**: dst ← src (call target's taint is also updated, but the engine stores at intermediate var; propagator must explicitly update dst)
- **strcat(dst, src)**: dst ← join(dst, src) (concatenation semantics)
- **memcpy(dst, src, n)**: dst ← src
- **memmove / strncpy**: same as memcpy
- **sprintf / snprintf / vsprintf / vsnprintf**: buf ← join(args[2+]) (the format string is not a taint source)
- **sscanf / fscanf**: args[2+] ← buf (the input is a taint source; output args inherit)

### Sources
- `TaintSourceScanner.scan(fn, sourceFamily)` walks the function, finds calls whose callee is in the source family, and seeds the destination arg as TAINTED
- Built-in destination conventions:
  - `recv/recvfrom/read/WSARecv/WSARecvFrom`: arg 1 (the buffer; arg 0 is the socket fd)
  - `fread/fgets/gets/getenv/fopen`: arg 0
  - `fscanf/sscanf`: arg 2 (after stream and format)
- `TaintSourceScanner.defaultSources()` reads the `taint.sources` family from `SinkFamilyRegistry` (populated from `sink-families.properties`)

## Critical TAC convention discovered

The TAC for a call like `memcpy(dst, src, n)` is:

```
call_1 = memcpy_0(dst_0, src_0, 50)
```

The call's **target** is `call_1` (an intermediate var),
NOT `dst_0`. The engine's dataflow update goes to
`facts[call_1]`, but the destination arg var (used at
the sink call) is `dst_0`. So the propagator must
**explicitly** update `facts[dst_0]` via `copyArgTaint`.

The same applies to strcpy, strcat, sprintf, sscanf.
Without the explicit update, the destination var stays
TOP and the framework reports CLEAN at the sink.

This is why R460-4c Step 5 was failing on P3/P4
initially: the propagator returned the right taint
value but the engine stored it in the wrong var.
Fixed by adding `copyArgTaint(call, facts, srcIdx, dstIdx)`
to each propagator.

## Known gap: cross-fn flow (L2)

Pattern P2 (badSource helper):
```c
void badSource(char *data) {
    int n = user_recv(data, 100);  // data is tainted inside badSource
}
void bad() {
    char buf[100];
    badSource(buf);
    execlp("sh", "sh", "-c", buf);  // expected: TAINTED
}
```

The framework's L2 (analyzeInter) does:
1. Run L1 on badSource with paramInit (no seed for `data`).
2. badSource's `data_0` fact is whatever L1 produces.
3. The propagator cross-fn summary would then apply
   the badSource summary to the caller's `buf`.

But the L2 currently only propagates taint from
caller's arg fact to callee's param fact via
`propagateArgument`. It doesn't propagate taint
**from callee's body to caller's call site**. That
is, after badSource's recv() taints badSource's
`data_0`, we need to update the caller's `buf_0`
based on badSource's summary, not the other way
around.

**Fix deferred to R460-4d**: implement
`FunctionSummary` integration with TaintFlowTransfer
so that the callee's summary (modifies/read/sinks)
propagates back to the caller's call site.

## What's NOT wired (deferred)

- `FunctionSummary` integration with TaintFlowTransfer (R460-4d)
- Cross-TU pointer-to-data taint propagation (R451 follow-up)
- `isRealHazard` filter for `param:*` placeholders (R448 already does this in legacy)
- The remaining 10+ propagator hooks (strcat already done; strncat, wcscpy, etc. not)
- The remaining source families (socket, accept, listen) — `recv`/`getenv` cover the bulk
- The remaining sanitizer families (input validation functions)

## Cross-project lessons

1. **TAC call target ≠ destination arg** — always check the call's structure before assuming where the result is stored. The engine stores the propagator's return at `call_target`, not at the destination arg. Propagators must mutate the destination arg fact directly.
2. **L2 cross-fn summary is the hard part** — single-function propagation works. The badSource pattern (caller → helper → recv → caller) requires FunctionSummary integration, which is the proper continuation.
3. **Source detection is simple per-function** — scanning the function body for source calls and seeding the destination arg is straightforward. The complexity is in cross-fn.
4. **Sanitizers reset taint, not propagate** — `realpath` doesn't propagate, it sanitizes. The propagator must explicitly set all args to CLEAN.
5. **Join is dataflow-specific, not lattice** — the previous lesson (R460-4b) still applies. strcat's join(dst, src) reflects concatenation semantics.
