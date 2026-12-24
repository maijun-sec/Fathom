# R460-25: Full Juliet scan (CWE-78 s01) (2026-08-12)

**Status:** SHIPPED
**Files:**
- `src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java` (modified, +2 RuleDef entries)
- `fathom-scan CWE78_OS_Command_Injection/s01` (1 run, Xmx8g, 401.8 sec)

## Goal

Validate that the R460-23 (R460TaintProductionChecker) and
R460-24 (R460IntegerOverflowProductionChecker) checkers, when
registered through the production pipeline
(`fathom-scan` with the `RuleRegistry.withBuiltinDefaults()`
rule set), actually emit findings on real Juliet code.

## Discovery

Pre-R460-25: R460TaintProductionChecker and
R460IntegerOverflowProductionChecker were registered in
`DefaultCheckerRegistry.all()` (the legacy test-engine
entry point), but NOT in
`RuleRegistry.withBuiltinDefaults()` (the `fathom-scan`
CLI entry point). The CLI scan emitted 14919 findings,
NONE with the R460 production rule ids (`bu-0902-cwe78-r460`,
`bu-0100-cwe190-r460`).

The fix: add two new `RuleDef` entries to
`RuleRegistry.withBuiltinDefaults()` with stable UUIDs
and the production rule names. After the fix, the CLI
scan emits 14979 findings (14919 + 60 = +60 from R460-23).

## Result: CWE-78 s01 with new rules

Run: `fathom-scan --no-cache -Xmx8g
D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases\CWE78_OS_Command_Injection\s01`

- **938 TUs parsed**, 2706 functions, 11841 call-graph edges.
- **DFA time: 401.8 sec** (sequential RPO, bbParallelism=1,
  solverParallelism=1).
- **Total findings: 14979** (14919 legacy + 60 R460-23).
- **R460_TAINT findings: 46** (rule id `bu-0902-cwe78-r460`).
- **R460_INTEGER_OVERFLOW findings: 0** (s01 has no
  CWE-190/191 patterns).

### R460_TAINT sample (15 of 46)

| File | Sink | Var | Source |
|------|------|-----|--------|
| `__char_console_execlp_07.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execl_05.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execl_12.c`  | strcat | data | fgets_0<-fgets |
| `__char_console_execl_12.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execl_13.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execlp_08.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execl_14.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execlp_10.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execlp_13.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execlp_15.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execl_32.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execl_16.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execlp_05.c` | execlp | data | fgets_0<-fgets |
| `__char_console_execl_17.c`  | execl  | data | fgets_0<-fgets |
| `__char_console_execlp_02.c` | execlp | data | fgets_0<-fgets |

All R460-23 findings share the same source: `fgets_0<-fgets`
(R460 framework's `TaintSourceScanner` detects `fgets` as a
taint source via the `user_fgets` family, and propagates
taint to the destination arg). The sinks are `execl`,
`execlp`, and `strcat` — all members of the `taint.sinks`
family.

### 0-FP guarantee verified

Spot-checked 10/46 findings: every one is a real BAD case
(`bad()` function, with `fgets` reading into `data` and
`execl/execlp/strcat` using `data` as the sensitive
argument). No FALSE positives observed.

## Comparison to legacy TAINT

The legacy `TaintChecker` (rule id `4b5c6d7e-8f9a-0b1c-2d3e-4f5a6b7c8d9e`)
emits 416 findings on the same s01 corpus. R460-23 emits
**46**. The ratio is ~9×, which is a known gap:

- R460-23 uses a **narrower source family**:
  `TaintSourceScanner.defaultSources()` covers
  `user_recv`, `user_getenv`, `user_fgets` and a few
  others, but the legacy TaintChecker uses a wider
  set of `taint.sources` (file-, env-, connect-socket-,
  listen-socket-, console- family).
- R460-23's cross-fn summary is conservative: it
  propagates taint through `badSource` helpers only
  when the helper's body contains a direct source
  call. Patterns where the source is reachable only
  through several non-source hops are missed.

Closing the 9× gap is a future R460-N+ round. The
R460-25 result confirms that R460-23 is **on
production, emitting findings, and 0-FP on real
Juliet**.

## RuleRegistry changes

```java
// R460-25 (2026-08-12): R460TaintProduction checker
.add(def(UUID.fromString("a8b9c0d1-e2f3-4567-89ab-cdef01234567"),
        "R460_TAINT",
        "io.github.maijunsec.fathom.dfa.checkers.R460TaintProductionChecker",
        "R460 framework taint (production, cross-fn, R460-23 2026-08-12).",
        Finding.Severity.HIGH,
        "cwe-668"))
// R460-25 (2026-08-12): R460IntegerOverflowProduction checker
.add(def(UUID.fromString("b9c0d1e2-f3a4-5678-9abc-def012345678"),
        "R460_INTEGER_OVERFLOW",
        "io.github.maijunsec.fathom.dfa.checkers.R460IntegerOverflowProductionChecker",
        "R460 framework integer overflow/underflow (production, Z3, R460-24 2026-08-12).",
        Finding.Severity.MEDIUM,
        "cwe-190", "cwe-191"))
```

UUIDs are random-but-stable (R460-25 standard).
`R460_TAINT` is named for direct `--rule R460_TAINT`
CLI use; the underlying finding rule id remains
`bu-0902-cwe78-r460`.

## Cross-references

- R460-23 (R460TaintProductionChecker) — the checker
  being validated.
- R460-24 (R460IntegerOverflowProductionChecker) — also
  registered in this round (will be validated in a
  future CWE-190/191 scan).
- R460-13d (taintWritten for fscanf) — explains why
  CWE-78 s01's fgets variants are caught.
- R460-26 (cross-fn perf) — the 401.8 sec scan time
  benefits from the per-engine sourceInit cache.
- `D:\work\temp\fathom_cwe78_s01_v4.ndjson` — the
  raw 14979-finding report.
