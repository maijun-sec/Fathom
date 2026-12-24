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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R308: a finding says which checker produced it.
 *
 * <p>A checker that reports a finding without a rule id used to leave
 * the finding nameless: the engine's fallback named it after the
 * finding's <em>kind</em> - "fathom:PATH" says "some path was
 * suspicious", not "the free-of-non-heap rule found this". The rule is
 * the thing a baseline file and a suppression file key on, so the
 * finding has to name it.</p>
 *
 * <p>The gate uses only APIs that exist before this change, so it
 * compiles against the old engine - where it fails, because the old
 * engine names the finding after its kind.</p>
 */
class R308FindingRuleAttributionTest {

    /**
     * The R384 shape: a static buffer is passed to a callee that frees
     * it. The finding is reported in the checker's post-pass, without a
     * rule id.
     */
    @Test
    void aFindingWithoutARuleIdNamesTheCheckerThatProducedIt() {
        String src =
                "void badSink(char *data);\n"
                + "void bad() {\n"
                + "    char *data;\n"
                + "    static char dataBuffer[100];\n"
                + "    data = dataBuffer;\n"
                + "    badSink(data);\n"
                + "}\n"
                + "void badSink(char *data) {\n"
                + "    free(data);\n"
                + "}\n";
        List<Finding> findings = run(src, FreeNonHeapChecker.class);
        assertTrue(!findings.isEmpty(),
                "R308: the free-of-non-heap case must produce a finding");
        for (Finding f : findings) {
            assertEquals("FreeNonHeap", f.ruleId(),
                    "R308: a finding without a rule id must name the checker "
                            + "that produced it, not the kind's backstop id");
        }
    }

    /**
     * A checker that states its own rule id keeps it - the producer
     * context only fills in a missing id.
     */
    @Test
    void aFindingThatCarriesItsOwnRuleIdKeepsIt() {
        List<Finding> findings = run("void f(void) {}\n",
                new StubChecker("R308StubWithOwnRule", "TheRuleItChose"));
        assertTrue(!findings.isEmpty(),
                "R308: the stub checker must produce a finding");
        for (Finding f : findings) {
            assertEquals("TheRuleItChose", f.ruleId(),
                    "R308: a checker that states its own rule id keeps it");
        }
    }

    /**
     * A checker that states no rule id of its own is named by its own
     * id - the rule's id, when it has one, comes first.
     */
    @Test
    void aCheckerWithoutItsOwnRuleIdIsNamedByItsId() {
        List<Finding> findings = run("void f(void) {}\n",
                new StubChecker("R308Stub", null));
        assertTrue(!findings.isEmpty(),
                "R308: the stub checker must produce a finding");
        for (Finding f : findings) {
            assertEquals("R308Stub", f.ruleId(),
                    "R308: a finding without a rule id must name the checker "
                            + "that produced it");
        }
    }

    // ─────────────────── helpers ───────────────────

    /** Run the engine over {@code src} with one checker. */
    private static List<Finding> run(String src, Object checker) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        GlobalTACStore store = s;
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        if (checker instanceof Class<?> c) {
            b.addClass(c.asSubclass(Checker.class));
        } else {
            b.addInstance((Checker) checker);
        }
        new AnalysisEngine(store, b.build(), reporter).run();
        return reporter.findings();
    }

    /**
     * A checker that reports one finding per function and says
     * nothing else - so the gate measures the engine's attribution and
     * not any checker's analysis.
     */
    private static final class StubChecker implements Checker {
        private final String id;
        private final String ruleId;

        StubChecker(String id, String ruleId) {
            this.id = id;
            this.ruleId = ruleId;
        }

        @Override public String id() { return id; }
        @Override public String description() { return "R308 stub checker"; }
        @Override public Finding.Severity defaultSeverity() {
            return Finding.Severity.MEDIUM;
        }
        @Override public Set<FactKind> declaredKinds() { return Set.of(); }

        @Override
        public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
            reporter.report(new Finding(Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(), "stub finding", fs.function(), null,
                    null, null, ruleId));
        }
    }
}
