# R418 (2026-08-09) — CWE-78 _45 (static global var) — 0 Δ (FINDINGS)

## Background

After R417 (+300 TP CWE-78 from _65-68 function pointer fix),
the next biggest CWE-78 FN family is `_45` (100 FN per
source family). The pattern is "data passed as a static
global variable from one function to another in the same
source file".

## Investigation

Created `R418Cwe78Variant45DiagnosticTest` to iterate the
_45 family (s01 only, 6 representative variants):
- console_execl
- connect_socket_w32_execvp / w32_spawnlp
- connect_socket_execl / system / popen

### Result: 0/6 TP

All 6 _45 variants produce 0 findings. The static
global var flow is the gap.

## Why 0 Δ

The _45 family pattern:
```c
static char * CWE78_..._45_badData;   // static global

static void badSink() {
    char * data = CWE78_..._45_badData;  // read global
    EXECLP(COMMAND_INT, COMMAND_INT,
           COMMAND_ARG1, COMMAND_ARG3, NULL);  // sink
}

void CWE78_..._45_bad() {
    char * data;
    data = recv(...);                    // source
    CWE78_..._45_badData = data;         // write global
    badSink();                            // call sink
}
```

For the analysis to fire:
1. `data` in `_45_bad` is tainted (recv is a source)
2. `CWE78_..._45_badData` is written to the global
3. `badSink` reads from the global
4. `data` in `badSink` is tainted via the global
5. `data` flows to the sink

The current per-function taint set doesn't track
static global var taint across functions. When
`badSink` reads `CWE78_..._45_badData`, the read is
not a Call arg — it's a direct global access. The
forward taint doesn't follow this.

The R246 implicit-this field chain fix handled
`this.field` propagation but not static global vars.
This is a different mechanism.

## Suggested fix (deferred)

A static global var taint propagation similar to R246:
- On `Assign` to a global var in function A, add the
  global var name to `taintedByFunction.get(A)` AND
  a global taint map
- On read of a global var in function B, check the
  global taint map. If the global is tainted, taint
  the local in B
- This requires a `GlobalTaint` map shared across
  functions, similar to `taintedByFunction`

Multi-round fix (similar to R246):
- R418-1: add `GlobalTaint` map and propagation on
  Assign to global
- R418-2: propagation on read of global
- R418-3: handle the case where global is set in
  multiple functions

## Cumulative state

CWE-78 R417 → R418:
- 4170 TP (R417) → 4170 TP (R418, no change)
- 0 FP (no regression)

The R418 fix is multi-round. Defer to R422+.

## Artifacts

- `R418Cwe78Variant45DiagnosticTest.java` — s01 _45
  iteration, 3.9s, 0/6 fire
- Confirmed: R417 fix is generic to function pointer
  calls; doesn't help static global var flow
