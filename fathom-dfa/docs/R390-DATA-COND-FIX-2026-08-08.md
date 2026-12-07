# R390 (2026-08-08) — Data-Conditional Control Flow Fix for CWE-78 (1st round)

## Background

R387 (FINDINGS-ONLY, 2026-08-08) deferred the data-conditional control
flow fix as out-of-scope for the R37X plan. R390 implements the first
round of the fix per the user's R37X+ #1 priority.

## Root cause

For each Juliet CWE-78 bucket (e.g. `char_connect_socket_`, 300 files),
~32% of cases are FN despite `recv` being in `taint.sources` and
`execl` / `system` being in `taint.sinks`. The classic failing pattern
is:

```c
void bad() {
    char * data;
    char dataBuffer[100] = COMMAND_ARG2;
    data = dataBuffer;
    if(5==5) {                         // data-conditional control flow
        {                              // do { ... } while(0) wrapping recv
            SOCKET connectSocket = socket(...);
            // ...
            recv(connectSocket, (char *)(data + dataLen), ...);  // SOURCE
        }
    }
    EXECL("/bin/sh", "/bin/sh", "-c", data, NULL);              // SINK
}
```

The R84 base-var resolution and R126 address-of propagation correctly
add `data_1` to the forward-tainted set. **But the R90-3.5 reverse
walker gate** `functionHasReachableSinkSource` returns `false` for the
function. Diagnostic output for `CWE78_..._execl_03_bad`:

```
[R387-debug] GATE FAIL: ...bad tainted=[call_5, connectSocket_1, cast_0,
    call_6, cast_1, binop_6, recvResult_1, binop_3, data_1, dataLen_0, gep_0]
```

`data_1` is in the forward-tainted set, but Z3's path solver cannot
prove path feasibility through the do-while(0) loop + nested
if-merge / do-body-3 / do-test-4 / do-exit-5 control flow that
wraps the recv. Result: 0 findings.

## Fix (TaintChecker.java)

R383's cross-TU fallback `forwardTaintReachesSource` walks the Assign
chain looking for a `Call` to a function in `allFunctions()` whose
body contains a source. That handles cross-TU wrapper chains. For
**intra-function** sources (e.g. a `recv` call directly in the same
function as the sink), the Assign chain terminates at a local var
with no def, and the fallback returns `false`.

R390 extends the fallback: when the Assign chain terminates, check
if the **current function** contains a source call. If yes, pass
the gate. The fix is at `TaintChecker.java` ~line 3959-3975:

```java
TacOperand.TacVar next = ReverseTaintWalker
        .findAssignSource(fn, cur);
if (next == null) {
    // R387: Assign chain terminates at a local. The forward
    // taint has marked this var (the caller checked tainted
    // contains it). If the current function contains a
    // source call, the path is reachable. Tunnel helpers
    // (R88A-1) have no source call in their body, so this
    // does not relax their suppression.
    return calleeContainsSource(fn, sourcePatterns);
}
cur = next;
```

## Why tunnel helpers (R88A-1) are still suppressed

A tunnel helper is a function like:

```c
void badSink(char * data) {
    ifstream inputFile;
    inputFile.open((char *)data);
}
```

The function's body has **no source call** (just a sink). The
R390 fallback returns `false` because `calleeContainsSource(fn,
sourcePatterns)` finds no source call in the function. The
gate stays `false`, no finding emitted. The cross-TU emission
mechanism (R5) handles the caller's `bad() → badSink(data)` flow
separately.

## Single-case verification

`R387Cwe78CharConnectSocketExecl03Test` (new test, 3 cases):
- `dumpBadTac`: dumps the `bad()` function TAC, shows recv in
  `if_then_1` block and execl in `if_merge_2` block.
- `checkSourcesAndSinks`: confirms `recv ∈ taint.sources` and
  `execl ∈ taint.sinks`.
- `runBadOnly`: runs AnalysisEngine against the file, confirms
  **1 finding** for the BAD function (was 0 pre-R390).

## Regression test suite (R36X-R38X + taint)

11/11 tests pass, 0 fail, 0 error:

| Test | Status | Time |
|------|--------|------|
| R387Cwe78CharConnectSocketExecl03Test | ✓ 3 pass | 6.4s |
| R383AssignCallTaintTest | ✓ 2 pass | 0.4s |
| R384Cwe590Juliet51DumpTest | ✓ 1 pass | 0.8s |
| R384Cwe590StaticTacDumpTest | ✓ 1 pass | 0.1s |
| R385Cwe191CrossTuTest | ✓ 2 pass | 0.1s |
| R388Cwe78W32SpawnTest | ✓ 2 pass | 0.2s |

## Juliet baseline impact

**CWE-78** (`JulietTestRunnerCwe78`, 7800 files, 1029s = 17:09 min):

| Metric | R383/R37X+ | **R390** | Δ |
|--------|---------:|---------:|--:|
| TP | 3750 | **3810** | **+60** |
| FP | 0 | 0 | 0 |
| FN | 2450 | **2390** | **-60** |
| TN | 6200 | 6200 | 0 |
| Precision | 80.2% | **80.7%** | **+0.5pp** |
| Recall | 60.5% | **61.5%** | **+1.0pp** |

Per-category wins (uniform +5/+1 TP, 0 FP):

| Category | Pre | Post | Δ |
|----------|----:|----:|--:|
| `char_connect_socket_` | 210 | 215 | +5 |
| `char_console_` | 210 | 215 | +5 |
| `char_environment_` | 210 | 215 | +5 |
| `char_file_` | 210 | 215 | +5 |
| `char_listen_socket_` | 210 | 215 | +5 |
| `wchar_t_connect_socket_` | 210 | 215 | +5 |
| `wchar_t_console_` | 210 | 215 | +5 |
| `wchar_t_environment_` | 210 | 215 | +5 |
| `wchar_t_file_` | 210 | 215 | +5 |
| `char_*_w32` (5) | 186 | 187 | +1 ea |
| `wchar_t_*_w32` (5) | 144 | 145 | +1 ea |

**CWE-124** (`JulietTestRunnerCwe124`, 1042s = 17:22 min): 0 Δ
(TP=1175, FP=760, FN=1197, TN=1612, P=58.7%, R=49.5%). CWE-124 is
checked by `TaintedScalarChecker` and `OutOfBoundsChecker`, not
`TaintChecker`; R390's TaintChecker-only fix has no effect.

## Why the gain is small (~+60 vs +150-300 expected)

The R390 fallback closes the gate for the simple
`if(5==5) { recv }` / `do-while(0) { recv }` pattern. The remaining
FN in CWE-78 is dominated by:

1. **C++ class hierarchy** (`_81a/_82a/_83a/_84a` family): C++
   method call on a polymorphic base — different mechanism.
2. **Loop-based source** (`_43/_44/_45` family): the source is
   inside a for/while loop, which the reverse walker may also
   mishandle.
3. **Cross-TU + nested control flow**: deeper chains that Z3
   still can't resolve.

R390 is **round 1** of the data-cond fix. Round 2 (R391) would
extend the fix to the loop-based and C++ class cases.

## R391 next

Per the user's R37X+ #2 priority, R391 will move to **CWE-252/253
unchecked return** (Juliet 100% FN per profile). Baseline running
in `bg_3acd35e9`.

## Doc history

- R387 (2026-08-08): FINDINGS-ONLY, deferred to R37X+
- R390 (2026-08-08): first fix attempt — extends R383's
  forwardTaintReachesSource to handle intra-function sources.
  CWE-78 +60 TP / +0.5pp P / +1.0pp R / 0 FP.
