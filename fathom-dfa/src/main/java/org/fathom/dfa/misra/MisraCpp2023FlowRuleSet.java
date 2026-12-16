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
package org.fathom.dfa.misra;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.fathom.dfa.checkers.taint.TaintChecker;
import org.fathom.dfa.analyze.Checker;
import org.fathom.dfa.analyze.CheckerContext;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.fathom.dfa.checkers.quality.UninitializedReadChecker;
import org.fathom.dfa.checkers.memory.UseAfterFreeChecker;
import org.fathom.dfa.rule.TaintRuleChecker;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.rules.RuleType;

/**
 * Fathom engine's MISRA C++:2023 <b>data-flow</b> rule set (4 rules).
 *
 * <p>Only rules that actually need the DFA / taint engine live here.
 * The rest of the MISRA C++:2023 rules are pure AST checks, and their
 * implementations live in the {@code StyleChecker} in the
 * {@code fathom-style} module.</p>
 *
 * <h2>Architectural principle</h2>
 *
 * <p>If a rule can be done on a translation unit with a single AST
 * pass, it should live in {@code MisraCpp2023StyleRuleSet} and be
 * implemented as a {@code StyleChecker}. Only when the rule requires
 * cross-function flow, taint propagation, or lifetime tracking does it
 * belong in this class.</p>
 *
 * <h2>The 4 rules in this set</h2>
 *
 * <ul>
 *   <li><b>0.3.2</b> &mdash; Preconditions of function calls (TaintRuleChecker, taint-DFA)</li>
 *   <li><b>4.1.3</b> &mdash; Undefined or severely unspecified behaviour (TaintRuleChecker, taint-DFA)</li>
 *   <li><b>6.8.1</b> &mdash; Object lifetime (extends UseAfterFreeChecker)</li>
 *   <li><b>11.6.2</b> &mdash; Read-after-write (extends UninitializedReadChecker)</li>
 * </ul>
 *
 * <h2>Integration with AnalysisEngine</h2>
 *
 * <pre>
 * MisraCpp2023FlowRuleSet flow = new MisraCpp2023FlowRuleSet();
 * for (Checker c : flow.checkers()) {
 *     registry.register(c);
 * }
 * AnalysisEngine engine = new AnalysisEngine(store, registry, reporter);
 * engine.run();
 * </pre>
 */
public final class MisraCpp2023FlowRuleSet {

    private final List<Checker> checkers;

    /** Construct the 4-rule set with the built-in default checkers. */
    public MisraCpp2023FlowRuleSet() {
        this.checkers = List.copyOf(buildCheckers());
    }

    /** Total number of rules in the set (4). */
    public int size() { return checkers.size(); }

    /** Per-checker list, ready to register into a {@link CheckerRegistry}.
     *  Each checker's id matches the rule id
     *  ({@code MisraCpp_<X>_<Y>_<Z>}). */
    public List<Checker> checkers() { return checkers; }

    /** All rule ids in the set, in registration order. */
    public List<String> ruleIds() {
        List<String> out = new ArrayList<>(checkers.size());
        for (Checker c : checkers) out.add(c.id());
        return out;
    }

    /**
     * Convenience: run each checker against a single
     * {@link DfaFunctionState} and forward findings to
     * {@code reporter}. Used in unit tests; production code goes
     * through {@code AnalysisEngine#run}, which handles entry-point
     * ordering and cross-TU traversal.
     */
    public void runFunction(DfaFunctionState state, FindingReporter reporter) {
        for (Checker c : checkers) {
            c.initFunction(state);
            c.checkFunction(state, reporter);
        }
    }

    /**
     * Run each checker against every function in the list. The
     * {@code initEngine} / {@code postPass} lifecycle hooks are
     * dispatched only once across the whole call, so the
     * {@link TaintChecker} internal static
     * cross-function summaries stay consistent.
     */
    public void runAll(List<DfaFunctionState> states,
                       FindingReporter reporter) {
        if (states == null || states.isEmpty()) return;
        CheckerContext ctx = new CheckerContext(null, null, reporter);
        for (Checker c : checkers) c.initEngine(ctx);
        for (DfaFunctionState s : states) {
            for (Checker c : checkers) c.initFunction(s);
            for (Checker c : checkers) c.checkFunction(s, reporter);
        }
        for (Checker c : checkers) c.postPass(reporter);
    }

    // ─────────────────── rule construction ───────────────────
    //
    // Each `buildXxx()` returns a Checker. buildCheckers()'s
    // returned list is the canonical rule order; tests assert on
    // size and rule id.

    private static List<Checker> buildCheckers() {
        List<Checker> out = new ArrayList<>();
        // 0.3.2  Function call preconditions (taint)
        out.add(new MisraCpp_0_3_2_UndefinedBehaviorPreconditions());
        // 4.1.3  Undefined behaviour (taint)
        out.add(new MisraCpp_4_1_3_UndefinedBehaviour());
        // 6.8.1  Object lifetime (use-after-free)
        out.add(new MisraCpp_6_8_1_ObjectLifetime());
        // 11.6.2  Read-after-write (uninit-read)
        out.add(new MisraCpp_11_6_2_UninitialisedRead());
        return out;
    }

    /** For tests: get the same default registry as the rest of the engine. */
    public static CheckerRegistry defaultRegistry() {
        return DefaultCheckerRegistry.all();
    }

    // ───────────────── individual rule checkers ─────────────────

    /**
     * 0.3.2  A function call must not violate the function's
     * preconditions. Implemented as a generic taint rule: report if
     * the first argument of a C string / memory function call may
     * be tainted. Sanitizers (explicit null / bounds / divisor
     * checks) aren't handled here yet; filtering happens on the AST
     * side.
     */
    public static final class MisraCpp_0_3_2_UndefinedBehaviorPreconditions
            extends TaintRuleChecker {
        public MisraCpp_0_3_2_UndefinedBehaviorPreconditions() {
            super("MisraCpp_0_3_2",
                    "MISRA Directive 0.3.2: A function call must not violate preconditions",
                    RuleType.GENERIC_TAINT,
                    Finding.Severity.HIGH,
                    "CWE-754",
                    // sources: functions that may read unchecked input
                    Set.of("read", "recv", "recvfrom", "fread", "fgets", "gets",
                            "scanf", "fscanf", "sscanf", "getenv", "rand"),
                    // sinks: functions that crash on null / OOB / 0
                    Set.of("memcpy", "memmove", "strcpy", "strcat", "strlen",
                            "strncat", "strncpy"),
                    Set.of());
        }
    }

    /**
     * 4.1.3  No undefined or severely unspecified behaviour. Generic
     * taint rule, using the default {@code taint.sources} /
     * {@code taint.sinks} family. The rule fires when a tainted
     * value flows into a generic taint sink (memcpy, strcpy,
     * system, etc.).
     */
    public static final class MisraCpp_4_1_3_UndefinedBehaviour
            extends TaintRuleChecker {
        public MisraCpp_4_1_3_UndefinedBehaviour() {
            super("MisraCpp_4_1_3",
                    "MISRA Rule 4.1.3: No undefined or severely unspecified behaviour",
                    RuleType.GENERIC_TAINT,
                    Finding.Severity.HIGH,
                    "CWE-758",
                    Set.of(), // empty -> use taint.sources default
                    Set.of(), // empty -> use taint.sinks default
                    Set.of());
        }
    }

    /**
     * 6.8.1  An object must not be accessed outside its lifetime.
     * Reuses the use-after-free infrastructure of
     * {@link UseAfterFreeChecker}.
     */
    public static final class MisraCpp_6_8_1_ObjectLifetime
            extends UseAfterFreeChecker {
        public MisraCpp_6_8_1_ObjectLifetime() { super(); }
        @Override public String id() { return "MisraCpp_6_8_1"; }
        @Override public String description() {
            return "MISRA Rule 6.8.1: An object must not be accessed outside its lifetime";
        }
        @Override public Finding.Severity defaultSeverity() {
            return Finding.Severity.HIGH;
        }
    }

    /**
     * 11.6.2  The value of an object must be written before being
     * read. Reuses {@link UninitializedReadChecker}.
     */
    public static final class MisraCpp_11_6_2_UninitialisedRead
            extends UninitializedReadChecker {
        public MisraCpp_11_6_2_UninitialisedRead() { super(); }
        @Override public String id() { return "MisraCpp_11_6_2"; }
        @Override public String description() {
            return "MISRA Rule 11.6.2: The value of an object must be written before being read";
        }
        @Override public Finding.Severity defaultSeverity() {
            return Finding.Severity.MEDIUM;
        }
    }

    // Suppress DfaChecker's unused-import warning
    // (kept for symmetry with the other rule sets).
    @SuppressWarnings("unused")
    private static final Class<?> DFA_CHECKER_REF = DfaChecker.class;
}
