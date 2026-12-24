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
package io.github.maijunsec.fathom.dfa.rule;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R259: the rule registry is the scan entry point, so "a checker that
 * exists" is not the same as "a checker that runs".
 *
 * <p>This gate pins three things:</p>
 * <ol>
 *   <li>The checkers whose Juliet measurement justifies them are
 *       registered, with the right checker class and CWE tags.</li>
 *   <li>A finding produced by a wired checker carries a rule id that
 *       resolves back to a registered rule &mdash; i.e. the finding is
 *       attributed, not orphaned.</li>
 *   <li>The checkers whose measurement does <em>not</em> justify them
 *       stay unregistered. This is the "measure before wiring"
 *       invariant made executable: wiring a checker that fires 576
 *       false positives on its own corpus is a regression, and the
 *       tripwire says so in code rather than only in a document.</li>
 * </ol>
 *
 * <p>The measured numbers this gate is based on are recorded in
 * {@code docs/R259-RULE-WIRING-2026-12-09.md}; the R311
 * re-measurements that moved one checker out of the unwired list
 * are recorded in
 * {@code docs/R311-LOCK-ORDER-AND-P0-MEASUREMENT-2026-12-17.md}.</p>
 *
 * <p>One checker is wired without a corpus number, and the reason
 * belongs here rather than only in a document: R311's
 * {@code LockOrderChecker} reports nothing on the Juliet corpus,
 * because the corpus has no AB-BA shape at all - the lock family
 * (CWE-667) is about lock <em>imbalance</em>. "The corpus cannot
 * answer this question" is not "the capability does not work", and
 * the evidence there is the self-written case that must fire. That
 * is a different situation from a checker whose family exists and
 * measures zero.</p>
 */
public class R259WiredRuleTest {

    /** Rule registry under test &mdash; the same factory the scan
     *  configuration uses when no rule file is supplied. */
    private static RuleRegistry registry() {
        return RuleRegistry.withBuiltinDefaults();
    }

    private static Optional<RuleDef> ruleNamed(String name) {
        return registry().rules().stream()
                .filter(d -> d.id().name().equals(name))
                .findFirst();
    }

    /** The CWE token a report consumer extracts from a rule id. */
    private static String cweTokenOf(String ruleId) {
        if (ruleId == null) return null;
        if (!ruleId.startsWith("fathom:CWE-")) return null;
        return "cwe-" + ruleId.substring("fathom:CWE-".length()).toLowerCase();
    }

    /** Build a checker registry the way the scan runner does: one
     *  checker instance per registered rule, instantiated from the
     *  rule's declared class. */
    private static CheckerRegistry scanRegistry() throws Exception {
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (RuleDef def : registry().rules()) {
            Class<?> c = Class.forName(def.javaClass());
            @SuppressWarnings("unchecked")
            Class<? extends io.github.maijunsec.fathom.dfa.analyze.Checker> cc =
                    (Class<? extends io.github.maijunsec.fathom.dfa.analyze.Checker>) c;
            b.addClass(cc);
        }
        return b.build();
    }

    /** Run a C source through the engine with the scan registry. */
    private static List<Finding> run(String source, String filename) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test/" + filename);
        FindingReporter reporter = new FindingReporter();
        try (AnalysisEngine engine = new AnalysisEngine(store,
                scanRegistry(),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build())) {
            engine.run();
        }
        return reporter.findings();
    }

    @Test
    @DisplayName("R259: INFINITE_LOOP rule is registered with the right class and tags")
    void infiniteLoopRuleIsRegistered() {
        RuleDef def = ruleNamed("INFINITE_LOOP").orElse(null);
        assertNotNull(def, "INFINITE_LOOP must be a registered rule: "
                + "without it the default scan never runs InfiniteLoopChecker");
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.quality.InfiniteLoopChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-835"),
                "INFINITE_LOOP must be tagged cwe-835, got " + def.cwe());
    }

    @Test
    @DisplayName("R259: ASSIGNING_INSTEAD_OF_COMPARING rule is registered")
    void assigningInsteadOfComparingRuleIsRegistered() {
        RuleDef def = ruleNamed("ASSIGNING_INSTEAD_OF_COMPARING").orElse(null);
        assertNotNull(def, "ASSIGNING_INSTEAD_OF_COMPARING must be a registered rule");
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.quality.AssigningInsteadOfComparingChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-481"),
                "must be tagged cwe-481, got " + def.cwe());
    }

    @Test
    @DisplayName("R259: WEAK_CRYPTO rule also covers the reversible-hash family")
    void weakCryptoRuleCoversReversibleHash() {
        RuleDef def = ruleNamed("WEAK_CRYPTO").orElse(null);
        assertNotNull(def);
        assertTrue(def.cwe().contains("cwe-327"),
                "must keep cwe-327, got " + def.cwe());
        assertTrue(def.cwe().contains("cwe-328"),
                "must cover cwe-328, got " + def.cwe());
        assertTrue(def.cwe().contains("cwe-338"),
                "must keep cwe-338, got " + def.cwe());
    }

    @Test
    @DisplayName("R311: LOCK_ORDER rule is registered with the right class and tags")
    void lockOrderRuleIsRegistered() {
        RuleDef def = ruleNamed("LOCK_ORDER").orElse(null);
        assertNotNull(def, "LOCK_ORDER must be a registered rule: the lock "
                + "family has two halves - R136 counts acquires against "
                + "releases (lock leak), this one compares their ORDER");
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.resource.LockOrderChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-833"),
                "LOCK_ORDER must be tagged cwe-833, got " + def.cwe());
    }

    @Test
    @DisplayName("R311: UNBOUNDED_RECURSION rule is registered with the right class and tags")
    void unboundedRecursionRuleIsRegistered() {
        RuleDef def = ruleNamed("UNBOUNDED_RECURSION").orElse(null);
        assertNotNull(def, "UNBOUNDED_RECURSION must be a registered rule: "
                + "the checker has existed since R156, and a checker with no "
                + "rule is never instantiated by the scan entry point - so "
                + "without the rule the capability is unreachable");
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-674"),
                "UNBOUNDED_RECURSION must be tagged cwe-674, got " + def.cwe());
    }

    @Test
    @DisplayName("R330: SIZEOF_MISMATCH rule is registered with the right class and tags")
    void sizeofMismatchRuleIsRegistered() {
        RuleDef def = ruleNamed("SIZEOF_MISMATCH").orElse(null);
        assertNotNull(def, "SIZEOF_MISMATCH must be a registered rule: the "
                + "checker has existed since R118 and it had NO rule, so the "
                + "scan entry point never instantiated it and the rule had "
                + "zero detections on its own family");
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.memory.SizeofMismatchChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-467"),
                "SIZEOF_MISMATCH must be tagged cwe-467, got " + def.cwe());
    }

    @Test
    @DisplayName("R259: a wired checker's finding resolves to a registered rule")
    void wiredCheckersProduceAttributedFindings() throws Exception {
        // One source per wired checker.
        List<String> sources = List.of(
                "void t() { for (;;) { } }",
                "int t(int x, int y) { if (x = y) { return 1; } return 0; }");
        List<String> names = List.of("infinite_loop_wired.c",
                "assign_in_cond_wired.c");

        List<Finding> all = new ArrayList<>();
        for (int i = 0; i < sources.size(); i++) {
            all.addAll(run(sources.get(i), names.get(i)));
        }

        List<String> expectedTokens = List.of("cwe-835", "cwe-481");
        for (String token : expectedTokens) {
            boolean sawAttributed = false;
            for (Finding f : all) {
                String tok = cweTokenOf(f.ruleId());
                if (tok == null) continue;
                if (!tok.equals(token)) continue;
                // The token must resolve to a registered rule, i.e. the
                // finding is not orphaned in the report.
                boolean registered = registry().rules().stream()
                        .anyMatch(d -> d.cwe().contains(tok) || d.tags().contains(tok));
                assertTrue(registered,
                        "finding for " + token + " has no registered rule: " + f);
                sawAttributed = true;
            }
            assertTrue(sawAttributed,
                    "expected at least one finding attributed to " + token
                            + ", got " + all);
        }
    }

    @Test
    @DisplayName("R259: checkers whose measurement does not justify them stay unwired")
    void unmeasuredCheckersAreNotWired() {
        // Measured on the Juliet corpus, one checker at a time:
        //   UnusedValueChecker      CWE-563  TP 445 / FP 576 / FN 137 / TN 6
        //   UselessCallChecker      CWE-563  TP   6 / FP  40 / FN 576 / TN 542
        //   DeadCodeChecker         CWE-561  TP   0 / FP   0 / FN   2 / TN   2
        //   NoEffectChecker         CWE-561  TP   0 / FP   0 / FN   2 / TN   2
        //   UnreachableChecker      CWE-561  TP   1 / FP   0 / FN   1 / TN   2
        //   SizeofMismatchChecker   CWE-467  TP  20 / FP   0 / FN   0 / TN  20
        //                                 (R259 measured TP   0 / FP   0 /
        //                                  FN  54 / TN  54 - the rule fired
        //                                  on nothing at all, because it
        //                                  compared the size ARGUMENT with
        //                                  the WIDTH of the pointer.  R330
        //                                  gave the rule the fact it needs -
        //                                  the IR now says whether a sizeof
        //                                  was taken on a POINTER - and the
        //                                  rule fires on its own family, so
        //                                  it earns its rule; see
        //                                  SIZEOF_MISMATCH.  The numbers are
        //                                  a 20-file sample of the 54-file
        //                                  family, both sides counted per
        //                                  SIDE - the old side of the same
        //                                  20 files measured TP 0 / FP 0 /
        //                                  FN 20 / TN 20.)
        //   UnboundedRecursionChecker CWE-674 TP  2 / FP   0 / FN   0 / TN   2
        //                                 (R259 measured 0 / 0 / 2 / 2; R311
        //                                  re-measured it as 2 / 0 / 0 / 2
        //                                  after the hard-cap heuristic was
        //                                  fixed, so the checker now earns
        //                                  its rule - see UNBOUNDED_RECURSION)
        //   BadAllocStrlenChecker   (no Juliet family in v1.3)
        // A checker that detects nothing on its own corpus, or that
        // floods it with false positives, must not be part of the
        // default scan until its capability is fixed.
        List<String> mustStayUnwired = List.of(
                "io.github.maijunsec.fathom.dfa.checkers.quality.DeadCodeChecker",
                "io.github.maijunsec.fathom.dfa.checkers.quality.UnusedValueChecker",
                "io.github.maijunsec.fathom.dfa.checkers.quality.UnreachableChecker",
                "io.github.maijunsec.fathom.dfa.checkers.quality.UselessCallChecker",
                "io.github.maijunsec.fathom.dfa.checkers.quality.NoEffectChecker",
                "io.github.maijunsec.fathom.dfa.checkers.memory.BadAllocStrlenChecker");

        List<String> registered = registry().rules().stream()
                .map(RuleDef::javaClass)
                .toList();
        for (String cls : mustStayUnwired) {
            assertFalse(registered.contains(cls),
                    cls + " is registered but its measurement does not "
                            + "justify running it in a default scan");
        }
    }
}
