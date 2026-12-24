# Kotlin DSL Reference

> A walk-through of the Kotlin DSL surface, the bindings
> the script engine injects, and the helper extensions
> that mirror the
> [`java-sca-ast-dsl-main`](../../../java-sca-ast-dsl-main) demo
> on the C/C++ side.

The Kotlin DSL is the structured-rule backend for
`fathom-rules`. A `kotlin { ... }` block in a
`.properties` rule file is run by the JSR-223
`KotlinScriptEngine`; the snippet's last expression is
the boolean verdict. The matcher is a
[`KotlinScriptStyleMatcher`](../../src/main/java/io/github/maijunsec/fathom/rules/KotlinScriptStyleMatcher.java).

## Bindings the engine injects

| Binding     | Type                       | Description |
|-------------|----------------------------|-------------|
| `node`      | the IASTNode (or null)     | the candidate node the visitor handed you |
| `children`  | `List<StyleMatchContext>`  | the node's immediate children, each wrapped in a `StyleMatchContext` |
| `bind`      | `StyleMatchContext`        | the same context the mini-DSL gets; use `bind.resolve("file")` etc. |

## Top-level helpers

The Kotlin snippet has the same combinators the
java-sca-ast-dsl-main demo ships, just adapted to the
C/C++ AST node types CDT exposes.

### `node.match { ... }`

Infix function. Runs the boolean query against the
candidate node.

```kotlin
node.match { kind == "CatchStatement" && function == null }
```

### `node.contain { ... }`

Infix function. Walks the node's immediate children and
fires if the predicate matches any of them. The
`SimpleStmt` / `BlockStmt` shape mirrors the java
demo's `CatchClause contain { simpleName == "ReturnStmt" }`.

```kotlin
node.contain { simpleName == "ReturnStmt" }
```

## Convenience properties (Java-style)

A `StyleMatchContext` exposes a few named properties
the script engine can read directly. The mini-DSL
already supports them; the Kotlin backend has the same
set.

| Property         | Type          | Notes |
|------------------|---------------|-------|
| `node`           | the IASTNode  | the candidate node itself |
| `file`           | `String`      | source file path |
| `line`           | `int`         | starting line number |
| `column`         | `int`         | starting column number |
| `offset`         | `int`         | file offset |
| `function`       | IASTNode?     | the enclosing function node |
| `parent`         | IASTNode?     | the parent node |
| `kind`           | `String`      | the node's simple class name |
| `names`          | `List<String>`| the simple names of the immediate children |
| `rawSignature`   | `String`      | the raw source text of the node |

Use the `bind.resolve("...")` form when the property is
dynamic (e.g. the rule author wants to read a custom
named binding). The property-name shortcuts in the table
above are sugar for `bind.resolve("...")`.

## Reflective helpers

A few extension functions expose the IASTNode's getters
through the same surface the java demo uses. The
extension set is intentionally small; the goal is
"enough to write a structured rule", not "enough to
reimplement Eclipse CDT's resolver".

```kotlin
// method / function introspection
val method = methodCallExpr.method               // ResolvedMethodDeclaration
val cls    = method.enclosingClass                // String (e.g. "java.lang.Throwable")
val argTypes = methodCallExpr.parameterTypes      // List<ResolvedType>

// taint-flow helper
val fnDecl = node.function                        // IASTFunctionDefinition
val fnName = fnDecl.methodName                    // String

// taint-flow sink/source recognition
val resType = expr.type                           // ResolvedType
val typeName = resType.typeName                   // String
val ancestors = resType.supers                    // List<String>
```

## Why two backends?

The mini-DSL is good for one-liners: it parses quickly,
it has zero startup cost, and it doesn't need Kotlin on
the classpath. The Kotlin backend is the right choice
when:

- the rule needs control flow (early return on a guard
  check, helper functions, etc.);
- the rule wants to call a static helper that's hard to
  express in the mini-DSL;
- the rule author is more comfortable in Kotlin than in
  a tiny expression language;
- the rule wants the same `node.match { ... }` /
  `node.contain { ... }` surface the
  `java-sca-ast-dsl-main` demo uses on the JVM side.

Both backends produce a `StyleMatcher`; the
`StyleRuleChecker` (in `fathom-parser`) walks the
matcher against the AST without knowing which one
produced it.

## See also

- [`DSL.md`](../DSL.md) — the canonical DSL guide,
  including the family reference syntax, the
  `ruleType` / `flow` extensions, and the
  `suppress` syntax.
- [`style-rules.kts`](./style-rules.kts) — example
  style rules in Kotlin form.
- [`flow-rules.kts`](./flow-rules.kts) — example
  data-flow rules in Kotlin form.
