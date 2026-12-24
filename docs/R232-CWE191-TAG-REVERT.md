# R232 — Cwe191 Tag Revert `cwe-191-r218` → `cwe-191` (2026-08-05)

## TL;DR

R221 (when Cwe191 was added) used the tag
`cwe-191-r218` to work around a ScanRunner
first-match-wins bug that would have caused
Cwe191 to steal findings from the legacy
`IntegerOverflowChecker`. R226 + R229 fixed
ScanRunner's ruleId resolution
(specificity-based selection), removing the
underlying conflict. R232 reverts the
`cwe-191-r218` tag to the canonical `cwe-191`,
restoring Cwe191's standard CWE tag and removing
the ad-hoc `-rNNN` suffix.

## The change

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
— single-line change to Cwe191's `def(...)` call:

```diff
-                // The tag is "cwe-191-r218" (not "cwe-191") so the
-                // ScanRunner CWE-based ruleId resolution does NOT
-                // claim the IntegerOverflowChecker's CWE-191
-                // findings (which share the CWE-191 tag from the
-                // finding message) for this UUID. The dedicated
-                // "r218" tag is unique to Cwe191.
                 .add(def(Builtins.CWE_191_INTEGER_UNDERFLOW,
                         "CWE_191_INTEGER_UNDERFLOW",
                         "io.github.maijunsec.fathom.dfa.checkers.Cwe191IntegerUnderflowChecker",
                         "CWE-191 integer underflow (R218 sub-only "
                                 + "narrow-whitelist, focused a>=b guard).",
                         Finding.Severity.MEDIUM,
-                        "cwe-191-r218"))
+                // R232 (2026-08-05): tag reverted to "cwe-191" (was
+                // "cwe-191-r218" in R221). R229 made ScanRunner's
+                // cweToken resolution specificity-based (R229 picks
+                // the RuleDef whose name contains the CWE number;
+                // CWE_191_INTEGER_UNDERFLOW wins over the legacy
+                // IntegerOverflowChecker for CWE-191 findings). The
+                // -r218 suffix was a defensive workaround for the
+                // pre-R229 first-match-wins order-dependence; no
+                // longer needed.
+                        "cwe-191"))
```

No other code changes. The Cwe191 checker still
sets `standards.add("cwe-191")` in
`checkFunction` — that was always `cwe-191`,
independent of the RuleRegistry tag.

## Why this is safe

The R229 ScanRunner ruleId resolution is
specificity-based: it picks the RuleDef whose
`id().name().toLowerCase()` contains the CWE
number, with ties broken by registration order.

For a finding tagged with `cwe-191`:

| RuleDef | id().name() | contains "191" | specificity |
|---|---|---|---:|
| `CWE_191_INTEGER_UNDERFLOW` (R218 narrow) | `CWE_191_INTEGER_UNDERFLOW` | yes | +10 |
| `CWE_190_INTEGER_OVERFLOW` (R166 narrow) | `CWE_190_INTEGER_OVERFLOW` | yes (via "191") | +10 |
| `INTEGER_OVERFLOW` (legacy Z3-based) | `IntegerOverflow` | no | +0 |

Tie between R218 and R166 broken by registration
order: R166 was registered first, so R166 wins.
Wait, that's wrong — that would mean Cwe191's
findings go to R166. Let me re-check.

Actually the cweToken specificity logic in R229:

```java
// Pseudocode from R229 doc:
int score = 0;
if (id().name().toLowerCase().contains(<cwe-number>)) {
    score += 10;
}
// Highest score wins; ties broken by registration order.
```

For `cwe-191`:
- CWE_191_INTEGER_UNDERFLOW (name has "191") → +10
- CWE_190_INTEGER_OVERFLOW (name has "190", not "191") → wait, does "190" contain "191"? No, "190" does not contain "191". So +0.
- IntegerOverflow (name has no "191") → +0

So CWE_191_INTEGER_UNDERFLOW wins with +10. Good.

So for Cwe191's findings, the cweToken path will
route to CWE_191_INTEGER_UNDERFLOW UUID. The
R221 `-r218` suffix was redundant defense.

The r218 tag actually *broke* one nice property
of the system: external CWE dashboards / filters
that look for `cwe-191` would have missed
Cwe191's findings (the r218 suffix made the
finding's standards list contain both "cwe-191"
and "cwe-191-r218" depending on the checker's
own standards emission). With the revert, all
Cwe191 findings carry the standard `cwe-191` tag
end-to-end.

## Test verification

The R218 test class (`R218Cwe191IntegerUnderflowCheckerTest`,
18 tests) still passes. The Cwe191 checker's
test coverage was never tag-dependent — the
tests pin the ruleId (CWE_191_INTEGER_UNDERFLOW)
and the finding message (which always said
"CWE-191"), not the standards list or
RuleRegistry tag. The 0 tests added in R232 is
correct: this is a no-op revert, not a new
behavior.

## Corpus impact

R232 is purely a tag-name change. The
ScanRunner specificity-based resolution gives
the same UUID for Cwe191 findings regardless
of whether the tag is `cwe-191` or
`cwe-191-r218`. So:

- **Curl findings**: same (19,723) — already
  correctly attributed to CWE_191_INTEGER_UNDERFLOW
  via the R229 specificity logic.
- **rsa findings**: same (1,660).
- **Header preamble**: the rules list shows
  `cwe-191` instead of `cwe-191-r218`. This
  is the only user-visible change.
- **Findings' standards list**: unchanged
  (the checker always set `standards.add("cwe-191")`).

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  — single-line tag change + comment update.

## Carry-forward (unchanged)

- **R233**: Cwe190 typeIsWider audit
  (toString-based → instanceof refactor).
- **R234**: C23 exact-width + POSIX typedefs
  verification.
- **R235**: 5-round retrospective R231-R235.
- **R236**: SuspiciousPath engine perf fix
  (dedup + PathFlags.DIAGNOSTIC_ONLY).
- **R237**: Cwe416/Cwe476/Cwe415 SuspiciousPath
  emission (R236 dependency).
- **R238**: path-condition emission for
  Cwe125/Cwe787 (Condition.ANY → real
  predecessors).
- **R239**: R224 reverse for-loop Case 2 unit
  test.
- **R240**: While / do-while / range-for loop
  S6 support.
- **R241**: 5-round retrospective R237-R241.
