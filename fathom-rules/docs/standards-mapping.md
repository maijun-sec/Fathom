# Rule ↔ Standard Decoupling

A Fathom rule has two distinct concerns:

| Concern | Where it lives | Format |
| --- | --- | --- |
| **How the rule fires** (what the AST/DFA checks for, severity, message) | The rule file (`misra-cpp-2023-style-rules.properties`, `misra-cpp-2023-flow-rules.properties`) | `style <id> { match { ... } }` |
| **Which standards classify the rule** (CWE, MISRA section, AUTOSAR, ...) | The standards mapping file (`misra-cpp-2023-standards.properties`) | flat or structured `standard <id> { ... }` |

The decoupling means a single rule can be tagged with **multiple standards**, and the standards can change without touching the rule logic.

## File layout

```
fathom-rules/src/main/resources/
    misra-cpp-2023/
        misra-cpp-2023-rules.properties        # family definitions (shared infra)
    misra-cpp-2023-standards.properties         # rule ↔ standard mapping (this design)
fathom-style/src/main/resources/
    misra-cpp-2023-style-rules.properties      # 168 AST-only rules (just id, name, severity, match)
fathom-dfa/src/main/resources/
    misra-cpp-2023-flow-rules.properties       # 11 taint/flow rules (just id, name, severity, sources/sinks)
```

## Standards file format

Two equivalent forms, freely mixable:

### Structured form (preferred for hand-written files)

```properties
standard MisraCpp_5_13_3 {
    references = [cwe-758, misra-cpp-2023:5.13.3]
    category   = "lexical-conventions"
    title      = "Octal constants shall not be used"
}
```

### Flat form (preferred for generated files)

```properties
MisraCpp_5_13_3.cwe            = 758
MisraCpp_5_13_3.misra-cpp-2023 = 5.13.3
```

The bundled `misra-cpp-2023-standards.properties` uses the flat form because it's auto-generated from the rule files' `cwe` fields.

## Reference syntax

A standard reference is a string with one of two shapes:

- `cwe-N` — a CWE identifier (canonical form uses a dash).
- `<standard-id>:<section>` — any other standard. e.g. `misra-cpp-2023:5.13.3`, `autosar-cpp14:M6-5-4`, `jsf:78`.

The `StandardRef` class parses both shapes; `RuleStandardsRegistry` indexes the mapping for O(1) lookup and provides reverse-lookup helpers (`rulesFor`, `rulesForStandard`).

## Public API

```java
// Direct use of the registry.
RuleStandardsRegistry reg = RuleStandardsRegistry
        .loadFromResource("/misra-cpp-2023-standards.properties");
List<StandardRef> refs = reg.standardsFor("MisraCpp_5_13_3");
// → [cwe-758, misra-cpp-2023:5.13.3]

// Reverse lookup.
List<String> cwe758 = reg.rulesFor(StandardRef.parse("cwe-758"));
// → [MisraCpp_5_13_3]

// Bundled convenience facade.
List<StandardRef> refs = MisraCpp2023Standards
        .standardsFor("MisraCpp_5_13_3");

// Post-process rule violations with the registry.
List<RuleViolation> raw = checker.run(tu);
List<RuleViolation> enriched = FindingEnricher.enrichAll(raw, reg);

// Or use the high-level runner that does this for you.
new MisraCpp2023StyleRuleSet().run(tu, reporter);
```

## What flows into the Finding

Every `RuleViolation` and `Finding` now carries a `standards()` field (a list of canonical strings like `cwe-758`, `misra-cpp-2023:5.13.3`). The field is populated:

1. From the `RuleStandardsRegistry` mapping (preferred, covers all listed standards).
2. From the rule file's legacy `cwe = "CWE-XXX"` field as a fallback (so existing rule files still produce a non-empty list when no mapping is configured).

The rule file's `cwe` field is preserved for backward compatibility but is no longer the source of truth — it acts as a hint that's also written to the standards mapping file.

## Adding a new standard

To tag every `MisraCpp_*` rule with the AUTOSAR C++:14 standard as well, add a second line per rule:

```properties
MisraCpp_5_13_3.cwe            = 758
MisraCpp_5_13_3.misra-cpp-2023 = 5.13.3
MisraCpp_5_13_3.autosar-cpp14  = M5-0-7   # new
```

The rule definition in `misra-cpp-2023-style-rules.properties` doesn't change. The finding produced by the rule will now include `autosar-cpp14:M5-0-7` in its `standards` list.

## Generating the mapping

```bash
python generate_misra_standards.py
```

The script extracts `cwe = "..."` from the rule files and emits a fresh `misra-cpp-2023-standards.properties` with one `cwe` and one `misra-cpp-2023` line per rule. Re-run after adding or removing rules.
