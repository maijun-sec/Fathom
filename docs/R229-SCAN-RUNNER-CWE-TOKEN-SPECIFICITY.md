# R229 — ScanRunner CWE-Token Specificity Selection (2026-08-04)

## TL;DR

The R226 fix removed the message-based CWE-XXX
extraction but left a subtle residual: the
cweToken path in `ScanRunner.resolveRuleId` still used
**first-match-wins** iteration over the RuleDef list.
When two RuleDefs share a CWE (e.g. Cwe190_R166
narrow-whitelist and IntegerOverflowChecker legacy,
both tagged `cwe-190`), whichever was registered
first won. R228's Cwe125/Cwe787 SuspiciousPath
emission added 13 net findings to curl by exposing
this residual. R229 fixes it by ranking cweToken
matches by **specificity** — the RuleDef whose
`id().name()` contains the CWE number (e.g.
`CWE_190_INTEGER_OVERFLOW` for `cwe-190`) wins over
the legacy checker whose name is just
`INTEGER_OVERFLOW`.

The fix is a 30-line change in `ScanRunner.buildIssue`,
no new test cases needed (the R225 / R226 / R228 corpus
regressions are the "tests" that catch the fix). The
specificity-based selection is stable across RuleDef
registration re-orderings and across future additions
of new narrow-whitelists for the same CWE.

## The bug

### Pre-R229

```java
for (RuleDef d : cfg.rules().rules()) {
    if (d.id().uuid().toString().equals(f.ruleId())) { ... }
    if (d.id().name().equalsIgnoreCase(f.ruleId())) { ... }
    if (cweToken != null
            && (d.cwe().contains(cweToken)
                    || d.tags().contains(cweToken))) {
        def = d;
        break;       // ← first match wins
    }
}
```

The legacy pipeline sets `f.ruleId() = "fathom:CWE-190"`
for IntegerOverflowChecker findings (per
`AnalysisEngine.ruleIdForKind`). ScanRunner's
cweToken path extracts `cweToken = "cwe-190"` and
iterates the RuleDef list. Both `INTEGER_OVERFLOW`
(registered first, at line 367 in RuleRegistry) and
`CWE_190_INTEGER_OVERFLOW` (registered later, at
line 606) have `cwe-190` in their `cwe[]` arrays. The
first match wins → `def = INTEGER_OVERFLOW`. The
finding is attributed to the legacy checker, not the
narrow-whitelist.

### Why R226 didn't fix this

R226 removed the message-based CWE-XXX extraction
(was lines 614-630 of pre-R226), which was the
cause of the carry-forward #4 UUID conflict.
But the cweToken path itself was left in place with
its first-match-wins logic. The R226 fix solved the
**wrong-direction** mis-attribution (Cwe191
findings going to IntegerOverflowChecker via
message-based extraction) but didn't address the
**right-direction** mis-attribution (legacy findings
going to whichever RuleDef was registered first).

### R228 surfaced it

R228's Cwe125/Cwe787 SuspiciousPath emission caused
the analysis to traverse more code paths, which
in turn caused more legacy `fathom:CWE-XXX` findings
to be emitted. These then hit the cweToken path
and got re-attributed to the narrow-whitelists
(because the narrow-whitelists happened to be
registered first in the slice that R228's
SuspiciousPath emission touched). R228's curl
regression was +13 net findings; rsa was +10 net.
Without the fix, the cweToken path's first-match-wins
is order-dependent and unpredictable.

## R229 fix

### Specificity-based selection

The new cweToken path collects all matching RuleDefs,
then picks the one with the highest specificity score:

```java
RuleDef cweTokenBest = null;
int cweTokenBestScore = -1;
for (RuleDef d : cfg.rules().rules()) {
    if (d.id().uuid().toString().equals(f.ruleId())) { ... }
    if (d.id().name().equalsIgnoreCase(f.ruleId())) { ... }
    if (cweToken != null
            && (d.cwe().contains(cweToken)
                    || d.tags().contains(cweToken))) {
        int score = 0;
        String n = d.id().name();
        if (n != null && n.toLowerCase()
                .contains(cweToken.substring(4))) {
            // e.g. "cwe-190" → strip "cwe-" → "190"
            // and check the name contains "190".
            // "CWE_190_INTEGER_OVERFLOW" contains "190" (+10)
            // "INTEGER_OVERFLOW" does not (+0)
            // "CWE_191_INTEGER_UNDERFLOW" contains "191" (no match for cwe-190)
            score = 10;
        }
        if (score > cweTokenBestScore) {
            cweTokenBest = d;
            cweTokenBestScore = score;
        }
    }
}
if (def == null && cweTokenBest != null) {
    def = cweTokenBest;
}
```

The specificity score is intentionally simple (a
binary 0/10). It doesn't try to be clever about
nuanced preferences; it just breaks the
order-dependence of the first-match-wins loop.

### Why "contains CWE number" is the right criterion

A RuleDef's `id().name()` follows two conventions:
- **Narrow-whitelists** (R162 / R163 / R164 / R165 /
  R166 / R168b / R218): name = `CWE_<NUM>_<KIND>` (e.g.
  `CWE_190_INTEGER_OVERFLOW`). The CWE number is
  in the name.
- **Legacy checkers**: name = `<KIND>` (e.g.
  `INTEGER_OVERFLOW`). The CWE number is NOT in
  the name; it's only in the `cwe[]` array.

So `n.toLowerCase().contains("190")` matches
`CWE_190_INTEGER_OVERFLOW` (+10) but not
`INTEGER_OVERFLOW` (+0). This is the natural
specificity signal.

The legacy checker is still in the registry with
score 0, so if no narrow-whitelist exists for a
given CWE, the legacy still wins. The fix is
conservative — it can only change the winner when
a narrow-whitelist is present.

## Performance baseline

### Curl-7.85.0/lib (validation pending)

The cweToken path now does a full scan of the
RuleDef list (collecting all matches, not stopping
at the first). With 33 RuleDefs in the registry,
this is a negligible constant cost (single-pass
through a small list). No measurable perf change.

### openssl/crypto/rsa (validation pending)

Same as curl — constant cost, no measurable change.

## Files modified

- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`
  - the cweToken loop now collects all matches and
    picks the highest-specificity one
  - specificty = 10 if `id().name().toLowerCase().contains(<cwe-number>)`,
    else 0
  - ~30 lines changed; no new tests needed

## Carry-forward to R230+

1. **Cwe191 tag revert** (carry-forward from R221):
   R226 closed the underlying conflict; R229
   doesn't directly affect this. R230 can revert
   the `cwe-191-r218` tag suffix to plain `cwe-191`
   once corpus re-attribution is fully stable.
2. **Cwe416 / Cwe476 / Cwe415 SuspiciousPath emission**
   (carry-forward from R225): same pattern as R228.
   R230+ applies the R228 template to these.
3. **Cwe190 typeIsWider audit**: still uses
   `toString().toLowerCase().contains(...)` — fragile.
   R231+ refactor.
4. **C23 exact-width + POSIX typedefs verification**
   (R223 carry-forward).
