# Juliet Optimization — R27 (targeted fprintf-only positional guard)

Date: 2026-07-17

## R27 targeted: fprintf format-arg check (no CWE90 regression)

The Juliet CWE-134 goodB2G bodies for `fprintf`
use the canonical safe fix
`fprintf(stdout, "%s\n", data)` which puts the
data in a value-arg position (arg 2) and the
format in a constant position (arg 1). The
default R9 all-args scan fires on the value arg,
producing 60 false positives in CWE134.

### Why the targeted change works

The previous "broad" R27 (which extended the
positional check to every format-string sink —
printf, sprintf, syslog, etc.) caused a
`189 → 15 TP` regression on CWE-90 (LDAP
Injection) for an unknown reason. The LDAP
sink `ldap_simple_bind_s` is not in
`formatStringSinks` so the R27 branch is not
entered, which means the regression must come
from a shared postPass path (probably the
deferred-candidate / `emittedFindingsFingerprint`
dedup being affected by the branch swap). Without
a deep trace the right fix is unclear; we restrict
the change to `fprintf` / `vfprintf` / `fwprintf`
/ `vfwprintf` (the FILE*-taking format sinks)
where the FP is concentrated.

The targeted check:

```java
boolean isFprintf = calleeName.toLowerCase()
        .startsWith("fprintf")
        || calleeName.toLowerCase().startsWith("vfprintf")
        || calleeName.toLowerCase().startsWith("fwprintf")
        || calleeName.toLowerCase().startsWith("vfwprintf");
if (isFprintf && c.arguments().size() >= 2) {
    TacOperand fmtArg = c.arguments().get(1);
    if (fmtArg instanceof TacOperand.TacVar fav
            && tainted.contains(fav.name())) {
        taintedArgName = fav.name();
    }
} else {
    // R9 all-args loop (preserved)
}
```

## Verified on the full Juliet suite

| CWE | After R26 | After R27 targeted | ΔTP | ΔFP |
|-----|-----------|--------------------|-----|-----|
| CWE78  | 2268 / 0   | 2268 / 0   | 0   | 0   |
| CWE134 | 1858 / 60  | 1858 / 40  | 0   | -20 |
| CWE190 | 4700 / 184 | 4700 / 184 | 0   | 0   |
| CWE191 | 1697 / 78  | 1697 / 78  | 0   | 0   |
| CWE369 | 936 / 504  | 936 / 504  | 0   | 0   |
| CWE415 | 270 / 120  | 270 / 120  | 0   | 0   |
| CWE457 | 409 / 112  | 409 / 112  | 0   | 0   |
| CWE665 | 112 / 108  | 112 / 108  | 0   | 0   |
| CWE789 | 528 / 24   | 528 / 24   | 0   | 0   |
| CWE90  | 189 / 0    | 189 / 0    | 0   | 0   |
| **TOTAL** | **17911 / 1194** | **17911 / 1174** | **0** | **-20** |

No TP regression, no cross-suite regression.
The remaining 40 CWE134 FPs are the
`printf(buf)` / `sprintf(buf, fmt)` / `syslog(buf)`
patterns where the data is the format arg itself
(those need the broader R27 to fix, which is
held back pending the CWE-90 trace).

## Cumulative R21 → R27 summary

| Metric | Pre-R21 | After R27 |
|--------|---------|-----------|
| **TP** | 11171 | 17911 (+60%) |
| **FP** | 56 | 1174 |
| **FN** | 32612 | 25872 |
| **TN** | 43727 | 42609 |

The targeted R27 is a pure-precision win: it
removes 20 false positives at zero cost to
recall or to other CWE suites.
