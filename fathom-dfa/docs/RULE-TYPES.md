# fathom-dfa TaintChecker Rule Types

> How the per-rule data-flow engine picks sources /
> sinks / sanitizers from a `TaintRule` and how the
> `RuleType` enum drives the defaults.

`fathom-dfa` exposes a `TaintChecker` (the legacy
monolithic checker) and a `TaintRuleChecker` (per-rule
typed checker). Every TaintRuleChecker is initialised
from a `TaintRule` loaded by
[`fathom-rules`](../../fathom-rules). This document
covers the configuration surface the rule set has on
the data-flow engine.

## Per-rule lifecycle

For every `TaintRule` the user declares in
`default-rules.properties` (or any project override
file), the engine materialises one
[`TaintRuleChecker`](../src/main/java/io/github/maijunsec/fathom/dfa/rule/TaintRuleChecker.java):

```
TaintRule (id, type, sources, sinks, sanitizers, ...)
    │
    ▼  ── TaintRuleChecker() constructor
    │
    │  effectiveSources()  --  rule's own OR type default
    │  effectiveSinks()    --  rule's own OR type default
    │  effectiveSanitizers() --  rule's own OR type default
    │
    ▼
    │
    │  SinkFamilyRegistry.defaults()
    │      .register("rule:<id>:sources",  sources)
    │      .register("rule:<id>:sinks",    sinks)
    │      .register("rule:<id>:sanitizers", sanitizers)
    │
    ▼  ── engine picks up the rule-scoped keys via
          setFamilyKeys("rule:<id>:sources",
                        "rule:<id>:sinks",
                        "rule:<id>:sanitizers")
```

The `id` of the TaintRule is also the `id()` of the
checker, and is what the engine puts in the
`ruleId` field of every `Finding` it emits. So a
SQL-injection finding is tellable apart from an
LDAP-injection finding in the report.

## `RuleType` → default family mapping

The
[`TaintRuleChecker.defaultFamilyKeys()`](../src/main/java/io/github/maijunsec/fathom/dfa/rule/TaintRuleChecker.java)
method is the single source of truth for the
`RuleType`-driven default family. The current
mapping is:

| `RuleType`              | default source family | default sink family     | default sanitizer family |
|-------------------------|----------------------|-------------------------|--------------------------|
| `COMMAND_INJECTION`     | `taint.sources`      | `command.sinks`         | `taint.sinks`            |
| `SQL_INJECTION`         | `taint.sources`      | `sql.sinks`             | `taint.sinks`            |
| `LDAP_INJECTION`        | `taint.sources`      | `ldap.sinks`            | `taint.sinks`            |
| `FORMAT_STRING`         | `taint.sources`      | `format-string.sinks`   | `taint.sinks`            |
| `PATH_TRAVERSAL`        | `taint.sources`      | `file-path.sinks`       | `path-sanitizers`        |
| `PROCESS_CONTROL`       | `taint.sources`      | `process-control.sinks` | `taint.sinks`            |
| `XXE`                   | `taint.sources`      | `xml.sinks`             | `taint.sinks`            |
| `UNSAFE_DESERIALIZATION`| `taint.sources`      | `deserialization.sinks` | `taint.sinks`            |
| `SSRF`                  | `taint.sources`      | `ssrf.sinks`            | `taint.sinks`            |
| `JNDI_INJECTION`        | `taint.sources`      | `jndi.sinks`            | `taint.sinks`            |
| `REGEX_INJECTION`       | `taint.sources`      | `regex.sinks`           | `taint.sinks`            |
| `XPATH_INJECTION`       | `taint.sources`      | `xpath.sinks`           | `taint.sinks`            |
| `GENERIC_TAINT`         | `taint.sources`      | `taint.sinks`           | `taint.sinks`            |

The families themselves are registered in
[`sink-families.properties`](../../fathom-dfa/src/main/resources/sink-families.properties).
A rule whose `sources` / `sinks` / `sanitizers` field
is non-empty always wins over the type default; a rule
with an empty field falls back to the type default.

## `FlowRule` and the `FlowRuleChecker`

A
[`FlowRule`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/FlowRule.java)
is the structured superset of `TaintRule`. The
[`FlowRuleChecker`](../src/main/java/io/github/maijunsec/fathom/dfa/rule/FlowRuleChecker.java)
honours every one of the extra knobs:

- `through` — registered under `rule:<id>:through` and
  consulted by the post-pass hook to decide whether a
  deferred candidate qualifies.
- `without` — registered under `rule:<id>:without` and
  used to suppress findings whose path touched a
  sanitiser.
- `guard` — a named predicate (`length-check`,
  `parameterised`, or `""` for "no guard"). The engine
  consults the guard before emitting a finding.
- `maxPathLength` — the longest source-to-sink path the
  engine is willing to report. Paths longer than this
  are dropped (long paths usually represent imprecise
  cross-function summaries, not real bugs).

## Building a registry from a `RuleSet`

The
[`DefaultCheckerRegistry.ruleDriven(RuleSet)`](../src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java)
factory does the per-rule materialisation for you:

```java
RuleSet rs = new RuleSetLoader()
        .loadFromResource("/default-rules.properties");
CheckerRegistry registry = DefaultCheckerRegistry.ruleDriven(rs);

AnalysisEngine engine = new AnalysisEngine(store, registry);
engine.run();
```

The factory drops the legacy `Taint` (generic) rule
whenever a more specific type is present, so a rule set
that defines every CWE family explicitly doesn't double
up on the same finding.

## Tests

- [`TaintRuleCheckerTest`](../../fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/rule/TaintRuleCheckerTest.java)
  covers the family-key resolution path.
- [`DefaultCheckerRegistryRuleDrivenTest`](../../fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistryRuleDrivenTest.java)
  covers the per-rule materialisation path.
