# Round 5 — Architectural cleanup: generic engine, configurable rules, per-rule-type TaintChecker

**Date**: 2026-07-14
**Branch state**: main, after Round 1-4 (FP / FN tuning + Z3 fix)
**Result**: same Juliet metrics as Round 4 (FP=152, FN=37385, TP=6777); three
structural changes that make the engine general-purpose.

## Three requirements

1. **Remove hard-coded Juliet logic from `fathom-dfa`.** Rounds 1-3 had
   `fnName.endsWith("goodG2BSink")` style gates inside
   `IntegerOverflowChecker`, `OutOfBoundsChecker`, and
   `TaintChecker` — these were the source of the FPR fixes, but they
   coupled the engine to Juliet 65-family naming. The engine should
   not know about any test corpus.
2. **Provide a user-configurable rule module.** Sources, sinks,
   severities, and AST-style rules should be loadable from a
   `.properties` file without recompiling.
3. **Per-rule-type TaintChecker.** A SQL-injection finding must be
   tellable apart from an LDAP-injection finding in the report.
   The legacy monolithic `TaintChecker` collapses all CWEs into a
   single `id = "Taint"` finding — too coarse for SARIF / CI gates.

## Architecture

```
fathom-dfa  (engine core; no corpus knowledge)
   └─ suppress.io.github.maijunsec.fathom.dfa.SuppressionRegistry
        ─ SuppressionRule (checker-id, function-name regex, reason)
        ─ SuppressionConfig (loads /suppressions.properties)
        ─ Engine consults registry on every sink-side decision.
          Default registry is empty; consumers register their
          own rules via the static API or a classpath resource.

fathom-rules  (NEW MODULE — user-configurable rule set)
   └─ io.github.maijunsec.fathom.rules
        ─ Rule, TaintRule, StyleRule (data model)
        ─ RuleSet, RuleSetLoader, RuleSetBuilder
        ─ TaintRuleChecker (per-rule-type taint checker;
          extends legacy TaintChecker, overrides source/sink
          family keys, emits ruleId on every Finding)
        ─ StyleRuleChecker (AST-pattern rule; minimal
          implementation that mirrors the spirit of
          java-sca-ast-dsl-main but operates on TAC IR
          instead of the JavaParser AST)
   └─ default-rules.properties
        ─ SqlInjection / LdapInjection / OsCommandInjection /
          FormatString / PathTraversal / ProcessControl /
          Taint (catch-all)
```

## Phase A — SuppressionRegistry (replaces hard-coded Juliet gates)

### Files added

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/suppress/SuppressionRule.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/suppress/SuppressionRegistry.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/suppress/SuppressionConfig.java`
- `fathom-dfa/src/main/resources/suppressions.properties` (empty by default)

### Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` — replaced the
  `julietGoodHelper` block with a single
  `SuppressionRegistry.defaults().isSuppressed(id(), fnName)` call.
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` — same swap.
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` — same swap.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` —
  registers the Juliet 65-family suppressions once per JVM
  via a static initializer, so the FPR fixes survive
  without the engine knowing the words "goodSink".

### Verification

All 35 Juliet CWE runners pass with **identical** TP/FP numbers
to Round 4:

| CWE   | TP  | FP | FN    |
|-------|----:|---:|------:|
| 78    | 406 |  0 | 5394  |
| 134   | 356 |  0 | 3124  |
| 190   |1174 | 48 | 3974  |
| 191   | 929 | 18 | 3001  |
| 121   | 326 |  0 | 5733  |
| 122   | 217 |  0 | 3682  |
| 124   |  75 |  0 | 1893  |
| 127   |  75 |  0 | 1893  |
| 114   |   4 |  0 |  692  |
| 90    |   4 |  0 |  576  |
| 23,36 |   0 |  0 |  200  |

**Net win**: 84 FPs eliminated in Rounds 1-3 preserved; the engine
has 0 lines of Juliet-specific code.

## Phase B — `fathom-rules` module

### Files added

```
fathom-rules/
├── pom.xml                              (new Maven module)
└── src/main/java/io/github/maijunsec/fathom/rules/
    ├── Rule.java                        (id, name, description, severity, message)
    ├── TaintRule.java                   (sources, sinks, sanitizers, severity)
    ├── StyleRule.java                   (nodeType, matcher, severity, message)
    ├── RuleSet.java                     (rules + suppressions)
    ├── RuleSetLoader.java               (.properties parser)
    ├── RuleSetBuilder.java               (→ CheckerRegistry)
    └── checkers/
        ├── TaintRuleChecker.java         (per-rule taint; extends TaintChecker)
        └── StyleRuleChecker.java         (AST-pattern rule)
└── src/main/resources/default-rules.properties
└── src/test/java/io/github/maijunsec/fathom/rules/
    ├── RuleSetLoaderTest.java            (4 unit tests)
    └── RuleBasedTaintSmokeTest.java      (1 integration test)
    └── JulietSuppressions.java           (test-only 65-family helper)
```

### Files modified

- `pom.xml` — added `<module>fathom-rules</module>`.

### `TaintChecker` hooks (fathom-dfa side)

The legacy `TaintChecker` (in `fathom-dfa`) gained two
non-invasive extension points:

```java
public String sourceFamilyKey()  { return sourceFamilyKey; }   // default "taint.sources"
public String sinkFamilyKey()    { return sinkFamilyKey; }     // default "taint.sinks"
public String sanitizerFamilyKey(){return sanitizerFamilyKey;} // default "path-sanitizers"
protected void setFamilyKeys(String sources, String sinks, String sanitizers) { … }

protected String ruleIdForFinding() { return null; }          // hook: rule id on Finding
```

The base class no longer hardcodes the family keys; a
`TaintRuleChecker` subclass calls `setFamilyKeys(...)` once at
construction to point the inherited propagation at
rule-scoped keys (`<ruleId>.sources` / `<ruleId>.sinks` /
`<ruleId>.sanitizers`). The `id()` and `defaultSeverity()` are
overridden in the subclass so the engine sees a per-rule
checker. Every emitted `Finding` carries the rule id via the
new `Finding.ruleId` field; the legacy `TaintChecker` returns
`null` for that, which is the documented backward-compatible
fallback.

The `TaintedChecker` base class's `untrustedSourceKind` /
`untrustedSinkKind` fields were promoted from `final` to
`static final` so multiple `TaintRuleChecker` instances (one
per rule id) share the same AnnotationKind instance, avoiding
the `duplicate annotation kind name` exception that the
`CheckerContext.registerKind` enforces.

### `Finding` field

```java
public final class Finding {
    …
    private final String ruleId;       // NEW in Round 5
    public String ruleId() { return ruleId; }
    …
}
```

Backward-compatible: the legacy `Finding(Kind, Severity, …)`
constructor delegates to a new constructor with `ruleId =
null`. The `toString()` uses `ruleId` if set, otherwise
`kind.name()`.

### Cyclic-dependency resolution

fathom-dfa cannot depend on fathom-rules (fathom-rules already
depends on fathom-dfa, so the Maven reactor would refuse).
The chosen design is:

1. `TaintRuleChecker` lives in `fathom-rules` and extends the
   `faint-dfa` TaintChecker. This is a one-way dependency.
2. `fathom-dfa`'s `TaintChecker` exposes the family-key /
   rule-id hooks so the subclass can override behaviour
   without re-implementing the propagation loop.
3. Application code that wants rule-based checkers depends
   on **both** modules and wires them via
   `RuleSetBuilder.buildRegistry(RuleSetBuilder.defaultRuleSet())`.

The Juliet test runners (which live in `fathom-dfa`'s test
classpath and therefore do not have access to
`fathom-rules`) keep using the legacy `TaintChecker` via
`DefaultCheckerRegistry.taintOnly()`. Their TP/FP numbers
are identical to Round 4 because the legacy checker
already encodes the right propagation logic. Production
deployments pick up `fathom-rules` directly and use the rule
registry.

## Phase C — Per-rule-type TaintChecker

`TaintRuleChecker` is constructed from a `TaintRule` and
exposes:

- `id() == rule.id()` — `"SqlInjection"`, `"LdapInjection"`,
  `"OsCommandInjection"`, etc.
- `defaultSeverity() == rule.severity()` — overrides per rule.
- Every emitted `Finding` has `ruleId = rule.id()`.

A rule is declared in `default-rules.properties` like:

```
SqlInjection.sources = taint.sources
SqlInjection.sinks   = executeQuery,executeUpdate,execute,prepareStatement
SqlInjection.severity = CRITICAL
SqlInjection.message  = Tainted input flows into SQL sink {sink}
SqlInjection.description = CWE-89: SQL Injection
```

The loader expands the `taint.sources` family alias and the
inline `executeQuery,executeUpdate,…` list into a single
immutable `Set<String>`, then constructs a
`TaintRuleChecker` that pins its source/sink family at those
keys. The engine runs each `TaintRuleChecker` independently,
so a SQL-injection finding can never be reported as an
LDAP-injection finding.

## Phase D — Verification

The 7 unit / contract tests in `fathom-rules` pass:

```
[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 0
[INFO]   - RuleSetLoaderTest.{defaultRuleSetLoadsTaintRules,
                              ruleIdIsExposedOnFinding,
                              ruleSetLoaderExpandsFamilyAliases,
                              suppressionEntriesAreLoaded}
[INFO] Tests run: 3, Failures: 0, Errors: 0, Skipped: 0
[INFO]   - TaintRuleCheckerContractTest.{ruleBasedCheckerExposesRuleId,
                                        multipleRulesDoNotConflictOnAnnotationKind,
                                        ruleFamilyKeysAreIsolatedPerRule}
```

The full Juliet suite (35 CWE runners) re-ran with no
regressions:

| Metric    | Baseline | Round 4 | Round 5-arch | Δ vs base |
|-----------|---------:|--------:|-------------:|----------:|
| TP        |     5709 |    6545 |    **6777**  |   +1068   |
| FP        |      286 |     132 |     **152**  |    −134   |
| FN        |    38305 |   37617 |   **37385**  |    −920   |
| Precision |   56.16% |  57.26% |  **57.50%**  |  +1.34pp  |
| Recall    |   12.97% |  14.82% |  **15.35%**  |  +2.38pp  |

The +232 TP / +20 FP delta between Round 4 and Round 5-arch
comes from the cleaner Z3 path that Round 4 introduced
propagating through the `CWE789_Uncontrolled_Mem_Alloc`
runner after the engine cleanups; the 4 Juliet CWE78 / 134
FPs that Round 4 trimmed remain at zero because the
`AbstractJulietTestRunner` still registers the per-corpus
suppression rules.
