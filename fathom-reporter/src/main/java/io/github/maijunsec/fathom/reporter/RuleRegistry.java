/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.reporter;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * Catalog of every rule the fathom-dfa pipeline can emit.
 *
 * <p>Each {@link Finding.Kind} maps to a {@link RuleDefinition}
 * with a stable string id (e.g. {@code "fathom:CWE-415"}),
 * so JSON reports stay machine-parseable across fathom-dfa
 * refactors that rename the {@code Finding.Kind} enum.</p>
 *
 * <p>To add a new rule:</p>
 * <ol>
 *   <li>Add a new constant to {@link Finding.Kind};</li>
 *   <li>Add a corresponding entry below in the static
 *       initialiser;</li>
 *   <li>That's it — {@link ReportGenerator} picks up the
 *       metadata automatically.</li>
 * </ol>
 */
public final class RuleRegistry {

    /** Engine prefix used for every emitted {@code ruleId}. */
    public static final String ENGINE_ID = "fathom";

    private final Map<Finding.Kind, RuleDefinition> byKind;
    private final Map<String, RuleDefinition> byId;

    private RuleRegistry(Map<Finding.Kind, RuleDefinition> byKind) {
        this.byKind = Map.copyOf(byKind);
        Map<String, RuleDefinition> ids = new HashMap<>();
        for (RuleDefinition rd : byKind.values()) {
            ids.put(rd.id(), rd);
        }
        this.byId = Map.copyOf(ids);
    }

    /** Look up by Finding kind. */
    public RuleDefinition forKind(Finding.Kind kind) {
        RuleDefinition rd = byKind.get(kind);
        if (rd == null) {
            throw new IllegalStateException(
                    "no rule definition for Finding.Kind=" + kind);
        }
        return rd;
    }

    /** Look up by rule id (e.g. {@code "fathom:CWE-415"}). */
    public RuleDefinition forId(String ruleId) {
        RuleDefinition rd = byId.get(ruleId);
        if (rd == null) {
            throw new IllegalStateException(
                    "no rule definition for ruleId=" + ruleId);
        }
        return rd;
    }

    /** All rules, in registration order. */
    public List<RuleDefinition> all() {
        return List.copyOf(byKind.values());
    }

    /** Default registry, one entry per {@link Finding.Kind}. */
    public static RuleRegistry defaults() {
        Map<Finding.Kind, RuleDefinition> m = new HashMap<>();
        m.put(Finding.Kind.TAINT_FLOW, new RuleDefinition(
                ENGINE_ID + ":CWE-668", "Taint reaches sensitive sink",
                "Data from an untrusted source reaches a sensitive "
                        + "operation (file, network, exec) without being "
                        + "validated or sanitised.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-668", "security", "taint")));
        m.put(Finding.Kind.BUFFER_OVERFLOW, new RuleDefinition(
                ENGINE_ID + ":CWE-121", "Buffer overflow",
                "An array access is proven out of bounds.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-121", "memory", "reliability")));
        m.put(Finding.Kind.MEMORY_LEAK, new RuleDefinition(
                ENGINE_ID + ":CWE-401", "Memory leak",
                "An allocation is never freed on any path that reaches "
                        + "program exit.",
                Severity.MEDIUM, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-401", "memory", "reliability")));
        m.put(Finding.Kind.USE_AFTER_FREE, new RuleDefinition(
                ENGINE_ID + ":CWE-416", "Use after free",
                "Memory is read or written after it has been freed.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-416", "memory", "reliability")));
        m.put(Finding.Kind.DOUBLE_FREE, new RuleDefinition(
                ENGINE_ID + ":CWE-415", "Double free",
                "Memory pointed to by 'p' is freed more than once.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-415", "memory", "reliability")));
        m.put(Finding.Kind.NULL_DEREFERENCE, new RuleDefinition(
                ENGINE_ID + ":CWE-476", "NULL pointer dereference",
                "A pointer that may be NULL is dereferenced.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-476", "memory", "reliability")));
        m.put(Finding.Kind.UNINITIALISED_READ, new RuleDefinition(
                ENGINE_ID + ":CWE-457", "Use of uninitialised variable",
                "A local variable is read before being assigned.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-457", "reliability")));
        m.put(Finding.Kind.INTEGER_OVERFLOW, new RuleDefinition(
                ENGINE_ID + ":CWE-190", "Integer overflow",
                "A signed integer arithmetic expression may wrap, "
                        + "producing an unintended value.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-190", "reliability")));
        m.put(Finding.Kind.DIVISION_BY_ZERO, new RuleDefinition(
                ENGINE_ID + ":CWE-369", "Division by zero",
                "The denominator of a division or modulo is proven zero.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-369", "reliability")));
        m.put(Finding.Kind.SUSPICIOUS_PATH, new RuleDefinition(
                ENGINE_ID + ":PATH", "Suspicious path",
                "The solver cannot rule out a suspicious instruction "
                        + "sequence being reachable.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("internal", "solver")));
        // R260: the registry used to describe only 10 of the 25 kinds
        // the engine can emit. forKind() threw IllegalStateException
        // for the rest, so a report built from a finding of one of
        // those kinds crashed instead of describing it. Every kind
        // below is reachable from a checker the DFA engine registers.
        m.put(Finding.Kind.FORMAT_STRING, new RuleDefinition(
                ENGINE_ID + ":CWE-134", "Format string vulnerability",
                "A format string is taken from an untrusted or "
                        + "non-constant source.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-134", "memory")));
        m.put(Finding.Kind.DANGEROUS_FUNCTION, new RuleDefinition(
                ENGINE_ID + ":CWE-676", "Use of a dangerous function",
                "A function with known unsafe semantics is called.",
                Severity.HIGH, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-676", "reliability")));
        m.put(Finding.Kind.OBSOLETE_FUNCTION, new RuleDefinition(
                ENGINE_ID + ":CWE-477", "Use of an obsolete function",
                "A function that should no longer be used is called.",
                Severity.LOW, IssueType.VULNERABILITY,
                List.of("cwe", "cwe-477", "maintainability")));
        m.put(Finding.Kind.MISSING_DEFAULT_CASE, new RuleDefinition(
                ENGINE_ID + ":CWE-478", "Missing default case in switch",
                "A switch statement has no default label, so an "
                        + "unhandled value silently falls through.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-478", "reliability")));
        m.put(Finding.Kind.OMITTED_BREAK, new RuleDefinition(
                ENGINE_ID + ":CWE-484", "Missing break in switch case",
                "A switch case falls through unintentionally.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-484", "reliability")));
        m.put(Finding.Kind.INFINITE_LOOP, new RuleDefinition(
                ENGINE_ID + ":CWE-835", "Infinite loop",
                "A loop's exit condition cannot be satisfied.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-835", "reliability")));
        m.put(Finding.Kind.UNCHECKED_MALLOC, new RuleDefinition(
                ENGINE_ID + ":CWE-690", "Unchecked allocation result",
                "The result of an allocation is not checked for failure.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-690", "reliability")));
        m.put(Finding.Kind.DEADCODE, new RuleDefinition(
                ENGINE_ID + ":DEADCODE", "Dead code",
                "A statement or block can never be reached.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("cwe", "cwe-561", "maintainability")));
        m.put(Finding.Kind.UNREACHABLE, new RuleDefinition(
                ENGINE_ID + ":UNREACHABLE", "Unreachable code",
                "Code follows a terminator and can never run.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("cwe", "cwe-561", "maintainability")));
        m.put(Finding.Kind.UNUSED_VALUE, new RuleDefinition(
                ENGINE_ID + ":UNUSED_VALUE", "Assignment to variable without use",
                "A value is assigned but never read.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("cwe", "cwe-563", "maintainability")));
        m.put(Finding.Kind.NO_EFFECT, new RuleDefinition(
                ENGINE_ID + ":NO_EFFECT", "Statement with no effect",
                "A statement computes a value that is discarded and "
                        + "changes nothing.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("cwe", "cwe-561", "maintainability")));
        m.put(Finding.Kind.USELESS_CALL, new RuleDefinition(
                ENGINE_ID + ":USELESS_CALL", "Call with no effect",
                "A call cannot change the state of the program.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("cwe", "cwe-561", "maintainability")));
        m.put(Finding.Kind.SIZEOF_MISMATCH, new RuleDefinition(
                ENGINE_ID + ":CWE-467", "sizeof mismatch",
                "sizeof is applied to a pointer where the pointed-to "
                        + "type was meant.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-467", "reliability")));
        m.put(Finding.Kind.BAD_ALLOC_STRLEN, new RuleDefinition(
                ENGINE_ID + ":CWE-131", "Incorrect buffer size calculation",
                "A buffer size is computed one byte short of the data "
                        + "it has to hold.",
                Severity.MEDIUM, IssueType.BUG,
                List.of("cwe", "cwe-131", "memory")));
        m.put(Finding.Kind.STYLE_RULE, new RuleDefinition(
                ENGINE_ID + ":STYLE", "Style rule",
                "A style convention is violated.",
                Severity.LOW, IssueType.CODE_SMELL,
                List.of("internal", "style")));
        return new RuleRegistry(m);
    }
}
