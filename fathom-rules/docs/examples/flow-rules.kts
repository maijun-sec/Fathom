// examples/flow-rules.kts
//
// A canonical Kotlin-DSL data-flow rule file. The
// helper `taint(id) { ... }` / `flow(id) { ... }` are
// the rule-construction DSLs that build a TaintRule /
// FlowRule from the structured fields.
//
// Reference design: java-sca-ast-dsl-main's
// `dsl/rule.kt` and `dsl/extend_node.kt`. The DSL here
// is adapted to the data-flow engine: every family
// reference resolves through the @-syntax the .properties
// loader uses, so the same rule content can live in
// either form.

import io.github.maijunsec.fathom.rules.Finding
import io.github.maijunsec.fathom.rules.RuleType

// ──── SQL Injection (CWE-89) ────

val sqlInjection = taint("SqlInjection") {
    description = "CWE-89: SQL Injection"
    ruleType    = RuleType.SQL_INJECTION
    severity    = Finding.Severity.CRITICAL
    message     = "Tainted input flows into SQL sink {sink}"
    cwe         = "CWE-89"
    sources     = setOf("read", "recv", "getenv", "getParameter")
    sinks       = setOf("executeQuery", "executeUpdate", "prepareStatement")
    sanitizers  = setOf("escapeString", "setString")
}

// ──── OS Command Injection (CWE-78) ────

val osCommandInjection = taint("OsCommandInjection") {
    description = "CWE-78: OS Command Injection"
    ruleType    = RuleType.COMMAND_INJECTION
    severity    = Finding.Severity.CRITICAL
    message     = "Tainted input flows into command sink {sink}"
    cwe         = "CWE-78"
    sources     = setOf("read", "recv", "getenv", "getParameter")
    sinks       = setOf("system", "execve", "execvp", "popen")
}

// ──── SQL Injection via Copy (structured flow) ────
//
// The structured-flow form: the data must have been
// seen by at least one function in `through` for the
// rule to fire. This filters out parameterised queries
// (the canonical safe fix for CWE-89) and fires only on
// the "tainted value reached the sink via a string
// copy" pattern.

val sqlInjectionViaCopy = flow("SqlInjectionViaCopy") {
    description   = "SQL injection via a string-copy propagator"
    ruleType      = RuleType.SQL_INJECTION
    severity      = Finding.Severity.HIGH
    message       = "Tainted value reached SQL sink via {through}"
    sources       = setOf("getParameter")
    sinks         = setOf("executeQuery", "executeUpdate")
    through       = setOf("strcpy", "strcat", "sprintf", "snprintf")
    without       = setOf("escapeString", "setString")
    guard         = "parameterised"
    maxPathLength = 16
}

// ──── Format String (CWE-134) ────

val formatString = taint("FormatString") {
    description = "CWE-134: Uncontrolled Format String"
    ruleType    = RuleType.FORMAT_STRING
    severity    = Finding.Severity.HIGH
    message     = "Tainted value used as format string in {sink}"
    cwe         = "CWE-134"
    sources     = setOf("read", "recv", "getenv")
    sinks       = setOf("printf", "fprintf", "sprintf", "snprintf",
                         "vprintf", "vfprintf", "vsprintf", "vsnprintf")
}

// ──── register the rule set with the loader ────

listOf(sqlInjection, osCommandInjection, sqlInjectionViaCopy, formatString)
