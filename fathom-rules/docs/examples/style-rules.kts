// examples/style-rules.kts
//
// A canonical Kotlin-DSL rule file for the fathom SAST
// engine. Each rule below is a structured function that
// takes the rule's `id`, `description`, `severity`, etc.
// and returns a fully-built `StyleRule`. The script is
// run at engine boot; the resulting rules are handed to
// the StyleRuleChecker (in fathom-parser) the same way
// the .properties-style rules are.
//
// Reference: the java-sca-ast-dsl-main demo's
// `zmj.test.java.sca.ast.dsl` package is the design
// inspiration. The surface mirrors the C/C++ side:
// every rule pins an IASTNode subclass, then evaluates
// a `node.match { ... }` / `node.contain { ... }`
// boolean query against the candidate.

import io.github.maijunsec.fathom.rules.Finding
import io.github.maijunsec.fathom.rules.StyleMatcherParser

// ──── empty catch block (CWE-390) ────

val emptyCatchBlock = style("EmptyCatchBlock") {
    description = "CWE-390: empty catch block"
    severity    = Finding.Severity.LOW
    message     = "Empty catch block at {file}:{line} silently swallows errors"
    cwe         = "CWE-390"
    nodeType    = "IASTDeclaration"

    // The DSL body: every `match` / `contain` block is a
    // boolean query against the candidate IASTNode. The
    // script engine injects `node`, `children`, and `bind`
    // (the StyleMatchContext) before evaluating the
    // expression; the last expression is the verdict.
    matcher = StyleMatcherParser.parse("""
        kind == "CatchStatement" and function == null
    """.trimIndent())
}

// ──── leftover debug code (a CWE example) ────

val debugCode = style("LeftoverDebugCode") {
    description = "Debug function left in production code"
    severity    = Finding.Severity.INFO
    message     = "Leftover debug function '{function}' at {file}:{line}"
    cwe         = "CWE-489"
    nodeType    = "IASTDeclaration"

    matcher = StyleMatcherParser.parse("""
        (methodName startWith "debug") and
        (parameterTypes.size == 1) and
        (parameterTypes[0].resolveType matches "java.util.List<.*?>")
    """.trimIndent())
}

// ──── dangerous method call ────

val printStackTrace = style("PrintStackTraceInThrow") {
    description = "e.printStackTrace() instead of a logger"
    severity    = Finding.Severity.LOW
    message     = "printStackTrace() at {file}:{line}; prefer a logger"
    cwe         = "CWE-396"
    nodeType    = "IASTDeclaration"

    matcher = StyleMatcherParser.parse("""
        (method.name == "printStackTrace")
        and (method.enclosingClass == "java.lang.Throwable")
    """.trimIndent())
}

// ──── empty finally block ────
//
// Demonstrates a `contain { ... }` query: the rule
// fires when the candidate node's children include a
// `ReturnStmt` that's a bare `return;` (no value).
val emptyFinally = style("EmptyFinally") {
    description = "Empty finally block silently swallows cleanup errors"
    severity    = Finding.Severity.LOW
    message     = "Empty finally at {file}:{line}"
    cwe         = "CWE-390"
    nodeType    = "IASTDeclaration"

    matcher = StyleMatcherParser.parse("""
        kind == "FinallyClause" and contain {
            simpleName == "Block" and function == null
        }
    """.trimIndent())
}

// ──── register the rule set with the loader ────
//
// In production, the engine reads the .properties file
// via RuleSetLoader and hands the StyleRule list to
// StyleRuleChecker. The .kts path is for users who
// want to compose rules programmatically — the helper
// `style(id) { ... }` is the rule-construction DSL that
// keeps the file readable while still being plain
// Kotlin.

listOf(emptyCatchBlock, debugCode, printStackTrace, emptyFinally)
