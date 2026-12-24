# fathom-rules DSL Guide

> Authoring rules for the Fathom SAST engine.
> Two DSL surfaces, one unified rule file.

`fathom-rules` ships a single, plain-text rule file format
that drives both the data-flow engine (`fathom-dfa`) and the
AST-pattern engine (`fathom-parser`). This guide covers
every form a rule can take, the family / type system that
back-references a single source-of-truth across rules, and
the optional Kotlin-scripting backend for style rules.

## Table of Contents

1. [The `.properties` rule file](#the-properties-rule-file)
2. [`family` — shared function-name sets](#family--shared-function-name-sets)
3. [`taint` — sources → sinks data-flow rules](#taint--sources--sinks-data-flow-rules)
4. [`flow` — structured data-flow rules](#flow--structured-data-flow-rules)
5. [`style` — AST-pattern rules](#style--ast-pattern-rules)
6. [The Kotlin DSL for style rules](#the-kotlin-dsl-for-style-rules)
7. [`suppress` — per-corpus silencing](#suppress--per-corpus-silencing)
8. [Quick reference](#quick-reference)

## The `.properties` rule file

A rule file is a plain UTF-8 text file. Every line is one
of:

- a **block** declaration (`taint <id> { ... }`,
  `flow <id> { ... }`, `style <id> { ... }`,
  `family <name> { ... }`);
- a **flat** assignment (`<id>.<field> = <value>` or
  `family.<name> = <value>`);
- a **suppression** entry
  (`suppress.<rule-id>.<fn-regex> = <reason>`);
- a `#` comment (runs to end-of-line);
- a blank line.

The block and flat forms coexist in the same file. Blocks
take precedence on overlapping fields; the loader's
[`RuleSetLoader`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/RuleSetLoader.java)
is the source of truth for parsing.

The default rule set lives in
[`default-rules.properties`](../src/main/resources/default-rules.properties).
A user can override any of its rules by dropping a
`*-rules.properties` file on the classpath before the
default one.

## `family` — shared function-name sets

A **family** is a named, reusable set of function-name
patterns. The same family can be referenced from many
rules, so the canonical "untrusted input" list lives in
exactly one place.

```properties
# block form (preferred for long lists)
family taint.sources {
    read, recv, recvfrom, fread, fgets, gets,
    scanf, fscanf, sscanf, getenv, getopt
}

# flat form
family.taint.sinks = system, popen, execve
```

A family is then referenced from inside a rule with the
`@` prefix:

```properties
taint SqlInjection {
    sources = [@taint.sources]    # expands to {read, recv, getenv, ...}
    sinks   = [executeQuery]
}
```

The loader expands every `@name` reference against the
families it has collected, so `TaintRule.sources()` always
carries concrete function names — never the literal string
`"taint.sources"`.

> **Backwards compatibility**: legacy rule files that
> wrote `sources = [taint.sources]` (no `@`) still load;
> the value is treated as a literal function name. New
> files should always use the `@` prefix for family
> references.

## `taint` — sources → sinks data-flow rules

The `taint` form is the canonical "untrusted input flows
into a sensitive sink" data-flow rule. The
[`TaintRule`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/TaintRule.java)
data class is the engine's entry point; one
`TaintRuleChecker` is materialised per rule at engine
start-up.

```properties
taint SqlInjection {
    description = "CWE-89: SQL Injection"
    ruleType    = SQL_INJECTION          # see "Rule types" below
    severity    = CRITICAL
    message     = "Tainted input flows into SQL sink {sink}"
    cwe         = "CWE-89"
    sources     = [@taint.sources]      # @-family reference
    sinks       = [@sql.sinks]          # or literal: [executeQuery, prepareStatement]
    sanitizers  = [@path-sanitizers]    # optional: known-safe transformations
}
```

### Fields

| Field         | Required | Default                 | Notes |
|---------------|----------|-------------------------|-------|
| `description` | no       | empty                   | human-readable |
| `ruleType`    | no       | `GENERIC_TAINT`         | canonical CWE family; see [Rule types](#rule-types) |
| `severity`    | no       | `MEDIUM`                | one of `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `message`     | no       | `"Tainted value flows into {sink}"` | supports `{sink}`, `{source}`, `{file}`, `{line}` |
| `cwe`         | no       | `ruleType.defaultCwe()` | the rule's canonical CWE; falls back to the type's default |
| `sources`     | no       | `ruleType`'s default    | the "untrusted input" function-name set |
| `sinks`       | no       | `ruleType`'s default    | the "sensitive output" function-name set |
| `sanitizers`  | no       | `[]`                    | functions whose return value is a known-safe transformation |
| `name`        | no       | `id`                    | human-readable name shown in reports |

A rule whose `sources` or `sinks` is empty automatically
picks up the [`RuleType`-driven defaults](#rule-types) so
the most terse form —

```properties
taint OsCommandInjection {
    ruleType = COMMAND_INJECTION
    sources  = [@taint.sources]
}
```

— still produces the canonical command-injection sink
findings.

### Rule types

`RuleType` is the canonical machine-readable key that
drives default families, the CWE, and the Finding.Kind.
The current set is:

| Type                  | id                    | default CWE | default sources        | default sinks         |
|-----------------------|-----------------------|-------------|------------------------|-----------------------|
| `COMMAND_INJECTION`   | `CommandInjection`    | `CWE-78`    | `taint.sources`        | `command.sinks`       |
| `SQL_INJECTION`       | `SqlInjection`        | `CWE-89`    | `taint.sources`        | `sql.sinks`           |
| `LDAP_INJECTION`      | `LdapInjection`       | `CWE-90`    | `taint.sources`        | `ldap.sinks`          |
| `FORMAT_STRING`       | `FormatString`        | `CWE-134`   | `taint.sources`        | `format-string.sinks` |
| `PATH_TRAVERSAL`      | `PathTraversal`       | `CWE-22`    | `taint.sources`        | `file-path.sinks` (sanitizers: `path-sanitizers`) |
| `PROCESS_CONTROL`     | `ProcessControl`      | `CWE-114`   | `taint.sources`        | `process-control.sinks` |
| `XXE`                 | `Xxe`                 | `CWE-611`   | `taint.sources`        | `xml.sinks`           |
| `SSRF`                | `Ssrf`                | `CWE-918`   | `taint.sources`        | `ssrf.sinks`          |
| `JNDI_INJECTION`      | `JndiInjection`       | `CWE-917`   | `taint.sources`        | `jndi.sinks`          |
| `REGEX_INJECTION`     | `RegexInjection`      | `CWE-1333`  | `taint.sources`        | `regex.sinks`         |
| `XPATH_INJECTION`     | `XPathInjection`      | `CWE-643`   | `taint.sources`        | `xpath.sinks`         |
| `GENERIC_TAINT`       | `Taint`               | (none)      | `taint.sources`        | `taint.sinks`         |

The id is case-insensitive and accepts both
`"SqlInjection"` (canonical) and `"SQL_INJECTION"`
(enum-name form) in the rule file.

## `flow` — structured data-flow rules

The `flow` form is the structured superset of `taint`. A
`FlowRule` adds three knobs the simpler rule doesn't have:

- `through` — a list of functions the data must flow
  through for the rule to fire. If empty, the rule fires
  on any source → sink flow (the `taint` behaviour).
- `without` — a list of functions whose presence in the
  chain suppresses the finding (the standard sanitiser
  pattern). Unioned with the type-default sanitiser
  family, so a rule doesn't have to repeat the standard
  list.
- `guard` — a named guard predicate. Built-in guards are:
  - `length-check` — the sink is preceded by a
    `if (data < N)` (or `data.length()`) guard, so the
    flow is safe.
  - `parameterised` — the sink is a parameterised query
    (`PreparedStatement` / `sqlite3_prepare_v2` /
    `PQexecParams`), so the SQL flow is safe.
  - `""` (empty) — no guard applied; every flow is
    reported.
- `maxPathLength` — the maximum chain length. The
  cross-function propagation machinery counts every step
  along the source-to-sink chain; findings whose path
  exceeds the limit are dropped (long paths usually
  represent imprecise summaries rather than real bugs).

```properties
flow SqlInjectionViaCopy {
    description   = "SQL injection via a string-copy propagator"
    ruleType      = SQL_INJECTION
    severity      = HIGH
    message       = "Tainted value reached SQL sink via {through}"
    sources       = [@taint.sources]
    sinks         = [@sql.sinks]
    through       = [strcpy, strcat, sprintf, snprintf]
    without       = [escape, parameterise]
    guard         = parameterised
    maxPathLength = 16
}
```

The [`FlowRuleChecker`](../../fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/FlowRuleChecker.java)
honours every one of these fields; the engine consults
the `through` family on the per-rule post-pass to decide
whether a deferred candidate should be emitted.

## `style` — AST-pattern rules

The `style` form declares a declarative AST-pattern rule
that the
[`StyleRuleChecker`](../../fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/style/StyleRuleChecker.java)
walks against every IASTNode in the translation unit. A
style rule has two mandatory fields and one of two
backends.

```properties
style EmptyCatchBlock {
    description = "CWE-390: empty catch block"
    severity    = LOW
    message     = "Empty catch block at {file}:{line} silently swallows errors"
    cwe         = "CWE-390"
    nodeType    = IASTDeclaration           # see below
    match { kind == "CatchStatement" and function == null }
}
```

`nodeType` is the simple name of the IASTNode subclass
the rule wants to visit (e.g. `IASTDeclaration`,
`IASTName`, `IASTTranslationUnit`). The
`StyleRuleChecker#resolveNodeType` map translates the
name to a class; unknown types are reported as a
configuration error at load time.

The two matcher backends are described in the next
section. Pick exactly one per rule.

## The Kotlin DSL for style rules

A `style` rule can carry *either* a `match { ... }`
mini-DSL *or* a `kotlin { ... }` block. The Kotlin
backend is the canonical way to write structured rules
that mirror the
[`java-sca-ast-dsl-main`](../../java-sca-ast-dsl-main) demo
on the C/C++ side: you get `node.match { ... }` /
`node.contain { ... }` infix functions, free access to
the IASTNode tree, and a real Kotlin script runtime.

```properties
style EmptyCatchBlock {
    description = "CWE-390: empty catch block"
    severity    = LOW
    message     = "Empty catch block at {file}:{line} silently swallows errors"
    cwe         = "CWE-390"
    nodeType    = IASTDeclaration
    kotlin {
        // `node` is the candidate IASTNode.
        // `bind` is the StyleMatchContext (use it for
        //         resolve("file") / resolve("line") / ...).
        // `children` is the immediate-children list.
        // The snippet's last expression is the result.
        node.match { kind == "CatchStatement" && function == null }
    }
}
```

The snippet is compiled and run by the JSR-223
`KotlinScriptEngine` at evaluation time. The
[`KotlinScriptStyleMatcher`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/KotlinScriptStyleMatcher.java)
resolves the engine via reflection so the
`fathom-rules` JAR does not hard-depend on
`kotlin-scripting-jsr223` — adding the runtime is
optional, and a missing engine raises a clear
[`EngineMissing`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/KotlinScriptStyleMatcher.java)
error.

### How the snippet is wired

Three bindings are injected into the script's scope
before evaluation:

| Binding     | Type                   | Notes |
|-------------|------------------------|-------|
| `node`      | the IASTNode (or null) | the candidate node, exactly what the visitor handed you |
| `children`  | `List<StyleMatchContext>` | the immediate children, useful for `node.contain { ... }` |
| `bind`      | `StyleMatchContext`    | the same context the mini-DSL gets; use `bind.resolve("file")` etc. |

The snippet's last expression is the boolean verdict.

### Mini-DSL → Kotlin bridge

The mini-DSL parser and the Kotlin backend share the
same `StyleMatcher` interface, so a rule file can mix
both. The mini-DSL is good for one-liners; the Kotlin
backend is the right choice for anything that needs
control flow, helper functions, or richer tree walks.

## `suppress` — per-corpus silencing

A `suppress.<rule-id>.<fnNameRegex> = <reason>` line
silences every finding whose `(ruleId, functionName)` pair
matches. The function-name pattern is a Java regex.

```properties
# Suppress every `_goodSink` helper in the SqlInjection
# rule (Juliet's CWE-89 65-family pattern).
suppress.SqlInjection..*_goodSink$ = Juliet CWE-89 65 helper

# Suppress every Taint-rule finding in the
# `badSource_test_*` test harness.
suppress.Taint.badSource_test_.* = test harness
```

The same suppression list is honoured by both engines:
the data-flow engine consults the
`SuppressionRegistry` at every sink-side decision, and
the AST-pattern engine consults it before emitting a
finding.

## Quick reference

```properties
# ── shared family definitions ──
family <name> {
    fn1, fn2, fn3
}
# or, flat form:
family.<name> = fn1, fn2, fn3

# ── data-flow rule (canonical) ──
taint <id> {
    description = "..."
    ruleType    = COMMAND_INJECTION      # optional
    severity    = CRITICAL
    message     = "...{sink}..."
    cwe         = "CWE-78"               # optional, falls back to type default
    sources     = [@taint.sources]       # or [literalName, ...]
    sinks       = [@command.sinks]       # or [literalName, ...]
    sanitizers  = [@path-sanitizers]     # optional
}

# ── data-flow rule (structured superset) ──
flow <id> {
    description   = "..."
    ruleType      = SQL_INJECTION
    severity      = HIGH
    message       = "..."
    sources       = [@taint.sources]
    sinks         = [@sql.sinks]
    through       = [strcpy, strcat]      # optional
    without       = [realpath]            # optional
    guard         = parameterised         # optional
    maxPathLength = 16                    # optional
}

# ── AST-pattern rule ──
style <id> {
    description = "..."
    severity    = LOW
    message     = "...{file}:{line}..."
    cwe         = "CWE-390"
    nodeType    = IASTDeclaration
    match { kind == "CatchStatement" and function == null }
    # — or, equivalently —
    # kotlin { node.match { kind == "CatchStatement" && function == null } }
}

# ── per-corpus suppression ──
suppress.<rule-id>.<fnNameRegex> = <reason>
```

### Quick recipes

**Add a new project-specific rule that just overrides
the message**: drop a `my-rules.properties` on the
classpath, redeclare the rule with a new `message` and
`severity`. The loader treats the redeclaration as a
complete replacement.

**Add a brand-new family**: define it once with
`family <name> { ... }` and reference it from any rule
with `@<name>`. The loader's
`unknownReferences()` diagnostic lets you catch typos
at engine boot.

**Add a brand-new RuleType**: edit
[`RuleType.java`](../../fathom-rules/src/main/java/io/github/maijunsec/fathom/rules/RuleType.java)
and add the mapping in
[`TaintRuleChecker.defaultFamilyKeys()`](../../fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/TaintRuleChecker.java).
Add a default CWE id, default source/sink family keys,
and a stable `id()` string. Renaming or removing an
existing type is a breaking change for downstream
consumers (CI dashboards, SARIF exporters).
