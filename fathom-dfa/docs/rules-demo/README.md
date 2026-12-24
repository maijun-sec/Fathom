# fathom-rules → fathom-dfa End-to-End Demo

> A runnable proof that the per-`RuleType` rule-driven
> pipeline classifies CWE families correctly.

## What it does

`io.github.maijunsec.fathom.dfa.RulesEndToEndDemo` loads
`fathom-rules/src/main/resources/default-rules.properties`,
builds a `ruleDriven` `CheckerRegistry`, parses a small
bundled C corpus, and runs every checker through the
full `AnalysisEngine` pipeline. The output is a per-scenario
verdict (OK / FAIL) that pinpoints every CWE family.

## How to run

```bash
mvn -pl fathom-dfa install -DskipTests
# Then, from the project root:
java -cp "$(cat fathom-dfa/target/cp.txt):fathom-dfa/target/classes:\
fathom-rules/target/classes:fathom-parser/target/classes:\
fathom-tac/target/classes:fathom-reporter/target/classes:\
fathom-style/target/classes:fathom-agent/target/classes:\
$(find fathom-parser/local-p2-repo -name '*.jar' -not -name '*sources*' -not -name '*javadoc*' | tr '\n' ':')" \
     io.github.maijunsec.fathom.dfa.RulesEndToEndDemo
```

A pre-recorded run is saved as
[`demo-output.txt`](./demo-output.txt) (this directory).

## Expected verdict

| Scenario               | RuleType                | Expect | Got |
|------------------------|-------------------------|--------|-----|
| CWE-89-bad             | `SqlInjection`          | fire   | ✓ 2 |
| CWE-89-goodSink        | `SqlInjection`          | silent | ✓ 0 |
| CWE-78-bad             | `OsCommandInjection`    | fire   | ✓ 2 |
| CWE-78-goodSink        | `OsCommandInjection`    | silent | ✓ 0 |
| CWE-134-bad            | `FormatString`          | fire   | ✓ 2 |
| CWE-134-goodSink       | `FormatString`          | silent | ✓ 0 |
| CWE-22-bad             | `PathTraversal`         | fire   | ✓ 2 |
| CWE-22-goodSink (realpath) | `PathTraversal`     | silent | ✓ 0 |
| CWE-90-bad             | `LdapInjection`         | fire   | ✓ 2 |
| CWE-114-bad            | `ProcessControl`        | fire   | ✓ 2 |
| benign (no tainted flow) | (any)                 | silent | ✓ 0 |

**Summary: 11 pass, 0 fail.**

## Why "2 findings" per bad scenario

Every bad scenario fires both the **per-rule TaintRuleChecker**
(`SqlInjection`, `OsCommandInjection`, …) and the **legacy
monolithic TaintChecker** (whose `id()` is `Taint`). The two
report the same bug with different ruleIds; this is by
design — the legacy TaintChecker is kept for the
"catch-all taint flow" report so users can still see the
generic finding even when the per-rule checkers are
disabled. Set `DefaultCheckerRegistry.ruleDrivenOnly(rs)` if
you want only the per-rule checkers.

## Adding a scenario

Drop a new `Scenario` into `BUNDLED_CORPUS`. The demo only
expects a label, a C source string, and a `Boolean expectFire`
(`null` for "informational only"). The regression test in
`RuleTypesEndToEndTest` carries the canonical scenario
matrix, so keep the two in sync.
