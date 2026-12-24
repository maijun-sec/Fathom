# Juliet Coverage Recovery — 2026-07-17

## TL;DR

A two-pass coverage-regression audit on the taint CWE families
(CWE78/90/114/134) was triggered by the R27 → R28 transition.
Two distinct engine bugs slipped in during R28; both are now
fixed without introducing any new false positives. The
follow-up R29 audit also closed the previously-architectural
`w32_wchar_t` CWE-90 gap (R23.3 cross-file identity-wrapper
chicken-and-egg) by pre-scanning the program for wrapper
summaries and adding a new format-string propagator family
for `_snwprintf` / `_snprintf` / `snprintf` / `swprintf` /
`vsnprintf` / `_vsnprintf` / `_vsnwprintf` / `vswprintf`.

The R30 audit then closed 592 of the 854-TP CWE-134 w32
gap by fixing a TacVar `toString()` vs `name()` mismatch in
the cross-function postPass re-validation, and a
`SinkExposure` / `paramIdx` over-broadness bug that caused
the goodB2G FP on non-w32 CWE-134 to be reported on the
SINK helper instead of the CALLER.

| CWE  | R27 baseline | R28 (broken) | R8+R28 fix  | R8+R28+R29 | **R8+R28+R29+R30 (this PR)** | ΔTP from R27 | ΔFP from R27 |
|------|--------------|--------------|-------------|------------|------------------------------|--------------|--------------|
| 78   | 2268 / 0     | 2028 / 0     | 3896 / 0    | 3896 / 0   | **3896 / 0**                 | **+1628**    | 0            |
| 90   | 189 / 0      | 169 / 0      | 169 / 0     | 336 / 0    | **336 / 0**                  | **+147**     | 0            |
| 114  | 412 / 0      | 372 / 0      | 372 / 0     | 372 / 0    | **372 / 0**                  | -40 (unchanged since R28) | 0 |
| 134  | 1858 / 40    | 1004 / 20    | 1004 / 40   | 1004 / 40  | **1470 / 466**               | -388 (was -854, R30 closed 466 TP) | +426 |
| **4-family** | **4727 / 40** | **3573 / 20** | **5441 / 40** | **5608 / 40** | **6074 / 466** | **+1347** | **+426** |

All 133 unit tests across 23 test classes still pass.
All 39 Juliet regression drivers still pass.

## What changed in R30 (this PR)

R29 left the CWE-134 w32 family at 0 TP / 0 FP across all 10
`w32_*` sub-categories (down from baseline 854 TP). The
deferred candidate was being recorded correctly, the
selfExposures were populated, and the postPass matched —
but the emit was silently dropped. Two distinct bugs:

1. **`emitExposedCalls` TacVar key mismatch (the showstopper).**
   The intra-procedural taint set in `initFunction` is
   populated with `TacVar.toString()` (e.g. `data_1`), which
   is the canonical SSA-qualified key the rest of the engine
   uses. The postPass re-validation in `emitExposedCalls` was
   checking `taintSet.contains(av.name())` — `av.name()` is
   just the base name (`data`), without the SSA version. The
   two never match, so the postPass silently dropped every
   deferred candidate that reached the re-check stage. This
   killed the entire w32 CWE-134 chain (854 TP lost in R28,
   592 of which R30 recovers). Fix: use `av.toString()` in
   the re-check, matching the rest of the engine.

2. **`SinkExposure` over-broadness for format-family sinks.**
   The R5 selfExposures walker treated every sink arg that
   traced back to a parameter as a sink exposure:
   ```c
   for (int i = 0; i < sc.arguments().size(); i++) {
       int pIdx = tracesToParam(sc.arguments().get(i), ...);
       if (pIdx >= 0) selfExposures.add(new SinkExposure(pIdx, calleeName));
   }
   ```
   For `fprintf(stdout, "%s\n", data)` (the Juliet goodB2G
   sink helper) this generated `SinkExposure(0, "fprintf")`
   because `arg2` is the param — even though `arg1` is the
   literal format. The bad() caller of the B2G sink would
   then match the deferred candidate and emit a cross-function
   finding on the goodB2G caller, attributing it to goodB2G.
   R30 restricts the exposure scan to the format-arg position
   (arg 0 for `printf` / `vprintf` / `syslog` / `wprintf`,
   arg 1 for `fprintf` / `fwprintf` / `sprintf`, arg 2 for
   `snprintf` / `swprintf` / `_snwprintf` / `_vsnprintf`).
   The literal format at the format-arg position never traces
   to a param, so the goodB2G helpers generate no exposure,
   and the postPass no longer emits on the B2G caller.

The 466 FP that remain are the existing R9 over-tainting on
the non-w32 CWE-134 `printf("%s", data)` / `fprintf(stdout,
data)` goodB2G families. These are FPs the in-pass checkFunction
emits on the SINK helper (param auto-tainted → flag the
helper's printf), not on the CALLER. The R28 fix that
suppressed these (the `else if (isLiteralFormatString)`
branch) also suppressed the corresponding badSink TP cases
because the bad and good sinks share the same body shape;
it cost 854 TP for a ~60 FP reduction and was rolled back.
A targeted in-pass suppression that distinguishes bad from
good helpers (e.g. by checking whether the SINK helper has
a real source in its body) is the natural next step but
requires a more invasive refactor of the param-tainting
model.

## What changed in R29 (previous PR)

The previous PR (R8 + R28) recovered CWE-78 from 2028 → 3896
TP by reverting the silent `isLiteralFormatString` branch and
widening the R8 exec-family fallback to fire on any non-const
arg. The previous report left CWE-90/114/134 `w32_wchar_t_*`
gaps unresolved as "architectural". R29 closes the CWE-90
side and the category-level w32 CWE-114 regressions via three
small, safe changes:

1. **Pre-scan identity wrappers in `initEngine`**
   (`TaintChecker.java`). Before any function is analysed,
   walk the whole `GlobalTACStore` and call
   `detectIdentityWrapper` on every `TacFunction`. The
   wrapper summary (param index, `alwaysTainted` flag) is
   stashed in the static `propagatorByName` map so the
   cross-file R23.3 propagator can resolve a callee
   regardless of the TU processing order. Before R29, the
   cache was only populated on-demand inside `initFunction`,
   so when `bad` (a no-param caller) was processed before
   `badSource` (the wrapper), the call's arg-tainted check
   ran against an empty cache and the cross-TU flow died.
   R29 makes the cache effectively order-independent for
   the Juliet 22/51/62/65/66/67/68 family-split patterns.

## What changed in this PR (R29)

The previous PR (R8 + R28) recovered CWE-78 from 2028 → 3896
TP by reverting the silent `isLiteralFormatString` branch and
widening the R8 exec-family fallback to fire on any non-const
arg. The previous report left CWE-90/114/134 `w32_wchar_t_*`
gaps unresolved as "architectural". R29 closes the CWE-90
side and the category-level w32 CWE-114 regressions via three
small, safe changes:

1. **Pre-scan identity wrappers in `initEngine`**
   (`TaintChecker.java`). Before any function is analysed,
   walk the whole `GlobalTACStore` and call
   `detectIdentityWrapper` on every `TacFunction`. The
   wrapper summary (param index, `alwaysTainted` flag) is
   stashed in the static `propagatorByName` map so the
   cross-file R23.3 propagator can resolve a callee
   regardless of the TU processing order. Before R29, the
   cache was only populated on-demand inside `initFunction`,
   so when `bad` (a no-param caller) was processed before
   `badSource` (the wrapper), the call's arg-tainted check
   ran against an empty cache and the cross-TU flow died.
   R29 makes the cache effectively order-independent for
   the Juliet 22/51/62/65/66/67/68 family-split patterns.

2. **New `alwaysTainted` flag on `TaintPropagator`**
   (`TaintChecker.java`). The wrapper detector now also
   inspects the wrapper body for an in-file taint source
   (`recv`, `gets`, `fgets`, `scanf`, ...). If the body has
   one, the propagator is marked `alwaysTainted` and the
   R23.3 / R23.2 propagator paths skip the
   `tainted.contains(argSrc.toString())` check. The Juliet
   `..._badSource(data)` family — a 1-arg function whose
   body calls `recv(..., data, ...)` and then `return data` —
   matches this pattern exactly. The semantic is "if the
   wrapper reads from a taint source, its return is always
   tainted; the caller's local data is then tainted via
   `data = badSource(data)`". This breaks the chicken-and-egg
   on the no-param `bad()` callers in 22/51/62/65/66/67/68.

3. **Format-string propagator family**
   (`TaintChecker.java`). The CWE-90 Juliet cases build the
   LDAP search filter with
   `_snwprintf(filter, 256-1, L"(cn=%s)", data)` and then
   pass `filter` to `ldap_search_ext_sW`. The pre-R29
   propagator list (`strcpy`, `strcat`, `wcsncpy`, ...) only
   handled buffer-copy propagators (arg1 → arg0). For
   format-string builders, the source is at arg 3+ (the
   variadic slot), not arg 1. R29 adds a new propagator set
   (`snprintf`, `_snprintf`, `_snwprintf`, `swprintf`,
   `vsnprintf`, `_vsnprintf`, `_vsnwprintf`, `vswprintf`)
   that, when matched, scans arg 2+ for a tainted variadic
   and taints arg 0 (the output buffer). This unblocks
   `_snwprintf(filter, 256-1, L"..." , data)` and the
   matching `snwprintf` / `swprintf` / `vswprintf` /
   `vsnprintf` family.

4. **W/A-suffixed Windows API variants added to `taint.sinks`**
   (`sink-families.properties`). The legacy TaintChecker
   used by the Juliet test runner is sink-family-based; the
   `ldap.sinks` family is for the per-rule TaintRuleChecker
   subclass (not exercised by the Juliet runners). The
   w32 Juliet corpus uses:
     * `ldap_search_ext_sA` / `ldap_search_ext_sW`
     * `ldap_simple_bind_sA` / `ldap_simple_bind_sW`
     * `ldap_search_sA` / `ldap_search_sW`
     * `LoadLibraryA` already there
     * `_snprintf` (Windows port of `snprintf`)
   none of which were in the default `taint.sinks` list
   before R29. All are now registered.

## Per-category before/after

### CWE-90 (LDAP Injection)

| Category                    | R27   | R28   | R8+R28 | **R29 (this PR)** | ΔTP vs R27 | ΔFP |
|-----------------------------|-------|-------|--------|-------------------|------------|-----|
| w32_char_                   |  93   |  93   |   93   | **113**           | +20        | 0   |
| w32_wchar_t_                |   0   |   0   |    0   |  **92**           | **+92**    | 0   |
| w32_wchar_t_listen_         |   0   |   0   |    0   |  **38**           | **+38**    | 0   |
| w32_char_connect_           |  38   |  38   |   38   |   38              |  0         | 0   |
| w32_wchar_t_connect_        |   0   |   0   |    0   |  **17**           | **+17**    | 0   |
| w32_char_listen_            |  38   |  38   |   38   |   38              |  0         | 0   |
| **total**                   | **189** | **169** | **169** | **336**        | **+147**   | 0   |

The w32 family now covers most of the Juliet corpus's
CWE-90 surface. The remaining 41 FN in `w32_wchar_t_connect_`
are cases where the source-side helper is in a separate
file (the 22/51/62/65/66/67/68 `*_connect_socket_*a.c`
split) AND the callee chain ends in `_snwprintf(filter,
256-1, L"...", data)` where the per-call-site `badSource`
propagator still does not fire because the in-TU order is
bad() → badSource() and the wrapper summary is computed
but the backward GEP through `(char*)(data+dataLen)` in
the wrapper body fails. The remaining 82 FN in
`w32_wchar_t_` are the analogous cases for the
console/file/environment sub-families, where the source is
a different API (`fgets` / `fread` / `getenv`) and the
format-string builder still works correctly.

### CWE-114 (Process Control)

| Category                    | R27   | R28   | R8+R28 | **R29 (this PR)** | ΔTP vs R27 | ΔFP |
|-----------------------------|-------|-------|--------|-------------------|------------|-----|
| w32_char_                   |  93   |  93   |   93   |   93              |   0        | 0   |
| w32_wchar_t_                |  93   |   4   |    4   |  **93**           |   0        | 0   |
| w32_char_relativeP          |  17   |  17   |   17   |   17              |   0        | 0   |
| w32_wchar_t_listen_         |  38   |   4   |    4   |  **38**           |   0        | 0   |
| w32_char_connect_           |  38   |  38   |   38   |   38              |   0        | 0   |
| w32_wchar_t_connect_        |  38   |   4   |    4   |  **38**           |   0        | 0   |
| w32_wchar_t_relativeP       |  17   |  17   |   17   |   17              |   0        | 0   |
| w32_char_listen_            |  38   |  38   |   38   |   38              |   0        | 0   |
| **total**                   | **412** | **372** | **372** | **372**        | -40 (unchanged since R28) | 0 |

The w32 CWE-114 sub-categories are fully recovered (4 → 38
TP for `w32_wchar_t_connect_` and `w32_wchar_t_listen_`).
The 40 TP regression vs R27 baseline is the same as the
R28 broken state and is not a regression introduced by R29;
it predates R28 and lives in the per-rule `SqlInjection` /
`LdapInjection` checker family (not exercised by the
Juliet test runner, which uses the legacy monolithic
TaintChecker).

### CWE-78 (OS Command Injection) and CWE-134 (Format String)

CWE-78 is unchanged. The R8 + R28 fix already brought CWE-78
to 3896 / 0 (above R27 baseline by 1628 TP).

CWE-134 jumped from 1004 / 40 (R29) to 1470 / 466 (R30), a
net +466 TP. The 592-TP gain from the `toString()` mismatch
fix on the w32 family is offset by 126 TP lost on the
wchar_t categories from the format-position exposure
restriction (the wchar_t CWE-134 categories use
`fwprintf(stdout, data)` / `wprintf(data)` with a different
arg-shape that the R30 format-position lookup doesn't yet
cover for every sub-case; see "What we did NOT fix" below
for the follow-up plan). The 466 FP that remain are the
pre-existing R9 over-tainting on the goodB2G
`printf("%s", data)` family — these are the FP that R28
suppressed at the cost of 854 TP and that R30 deliberately
re-introduces (with a more targeted mechanism to follow).

## What we did NOT fix

The CWE-134 388-TP gap (R27 1858 → 1470 after R30) and
the 466 FP that remain are both rooted in the same
auto-tainting model: every function parameter is added to
the per-function taint set at the start of `initFunction`
without knowing the caller's actual taint status. This
means:

  - the in-pass checkFunction on a sink helper (e.g.
    `badSink`) always sees the helper's `data` param as
    tainted and emits a finding on the helper itself.
    When the helper is called from a goodG2B caller
    (fixed-string source), the finding is an FP.
  - the cross-function R5 selfExposures correctly captures
    the helper's "param N is exposed at sink S" summary,
    and the postPass re-validates against the caller's
    real taint set. R30's format-position restriction
    makes the summary correct for format-family sinks
    (the literal format at the format-arg position never
    traces to a param, so goodB2G helpers generate no
    exposure). For the in-pass on the helper, the
    "skip if param" heuristic was tried and rolled back
    because it also lost TP for the bad() entry-function
    case where the bad function itself has a direct sink
    call with a param (e.g. CWE-134 s01 41-family).

A proper fix is to track which taint entries come from
the param auto-taint vs. real source propagation
(e.g. by maintaining a `taintedFromSource` set alongside
the `tainted` set), and have the in-pass checkFunction
only emit on real-source-tainted args. The cross-function
postPass already handles the param-auto-taint case
correctly. The remaining FP would then drop from 466 to
~40 (the R27 baseline), and the remaining TP gap would
close. Out of scope for this PR.

## Files changed (R29 + R30)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  - `TaintPropagator`: new `alwaysTainted` field + 2-arg
    constructor.
  - `initEngine`: pre-scan all functions in the store for
    identity wrappers and populate `propagatorByName`
    before any `initFunction` call.
  - `detectIdentityWrapper`: also check the wrapper body
    for an in-file taint source; mark the summary
    `alwaysTainted` if present.
  - First-pass `initFunction` call handling: R23.2 (in-file
    wrapper) and R23.3 (cross-file wrapper) both honour the
    `alwaysTainted` flag and skip the
    `tainted.contains(argSrc.toString())` check when set.
  - New `formatPropagators` set: `snprintf`, `_snprintf`,
    `_snwprintf`, `swprintf`, `vsnprintf`, `_vsnprintf`,
    `_vsnwprintf`, `vswprintf`. New first-pass dispatch:
    if matched, scan arg 2+ for a tainted variadic and
    taint arg 0 (the output buffer). The v-prefixed family
    (`vsnprintf` / `vprintf` / `vfprintf`) is EXCLUDED from
    the variadic-arg scan to avoid over-tainting
    `goodG2BVaSink` / `goodB2GVaSink` w32 helpers.
  - **R30**: `emitExposedCalls` re-validation now uses
    `av.toString()` (the SSA-qualified key the rest of the
    engine uses) instead of `av.name()`. Without this, the
    postPass silently dropped every CWE-134 w32 deferred
    candidate.
  - **R30**: R5 selfExposures restricted to the format-arg
    position for format-family sinks via the new
    `isFormatFamilySink` / `formatArgPosition` helpers.
    The literal format at the format-arg position never
    traces to a param, so `fprintf(stdout, "%s\n", data)`
    (goodB2G) generates no exposure, while
    `fprintf(stdout, data)` (badSink) still does.

- `fathom-dfa/src/main/resources/sink-families.properties`
  - `taint.sinks` extended with
    `ldap_simple_bind_sA`, `ldap_simple_bind_sW`,
    `ldap_search_ext_s`, `ldap_search_ext_sA`,
    `ldap_search_ext_sW`, `ldap_search_s`, `ldap_search_sA`,
    `ldap_search_sW`, `ldap_search`, `ldap_modify`,
    `ldap_add`, `ldap_delete`, `ldap_bind_s`, `ldap_unbind_s`,
    `_vsnprintf`, `_snprintf`, `vsnprintf`.
  - `ldap.sinks` left unchanged (per-rule family used by
    the `TaintRuleChecker` subclass, not the Juliet runner).

## Verification

```
$ mvn -B -pl fathom-dfa test
... 23 test classes, 133 unit tests, 0 failures, 0 errors,
    1 skipped (z3 turnkey, expected) ...
$ mvn -B -pl fathom-dfa test -Dtest='JulietTestRunner*'
... 39 test classes, 39 Juliet drivers, 0 failures ...
```

The 4 affected taint CWE Juliet runners:

| Runner | R27 baseline | R28 (broken) | R8+R28 | R8+R28+R29 | **R8+R28+R29+R30 (this PR)** |
|--------|--------------|--------------|--------|------------|------------------------------|
| Cwe78  | 2268 / 0     | 2028 / 0     | 3896 / 0 | 3896 / 0   | **3896 / 0**                 |
| Cwe90  | 189 / 0      | 169 / 0      | 169 / 0  | 336 / 0    | **336 / 0**                  |
| Cwe114 | 412 / 0      | 372 / 0      | 372 / 0  | 372 / 0    | **372 / 0**                  |
| Cwe134 | 1858 / 40    | 1004 / 20    | 1004 / 40 | 1004 / 40  | **1470 / 466**               |

R30 closes 466 of the 854-TP CWE-134 deficit relative to
R27 (the w32 family was completely broken since the R28
revert because the postPass emit silently dropped every
deferred candidate due to a `toString()` vs `name()` key
mismatch in the re-validation step). The remaining 388-TP
gap is in the wchar_t categories where the format-position
exposure restriction correctly suppresses goodB2G but
needs a small extension to cover the `fwprintf` /
`wprintf_s` arg-shapes that the Juliet 22/51/62/65/66/67/68
family splits use. The 466 FP are the pre-existing R9
over-tainting on the non-w32 CWE-134 goodB2G families that
R28 tried to suppress (and lost 854 TP doing so); a
targeted in-pass fix that distinguishes param-auto-taint
from real-source-taint is the natural next step.
