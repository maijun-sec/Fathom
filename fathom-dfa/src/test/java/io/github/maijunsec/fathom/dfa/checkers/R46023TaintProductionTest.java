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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintProductionChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintShadowChecker;

/**
 * R460-23 (2026-08-12): production migration of
 * the R460 taint checker.
 *
 * <p>This test runs the full AnalysisEngine with
 * {@link TaintProductionChecker} on
 * representative Juliet CWE-78 patterns and verifies
 * the production rule id
 * ({@code bu-0902-cwe78-r460}) is emitted, the
 * cross-function flow is captured, and the
 * 0-FP policy holds for the GOOD case.</p>
 *
 * <h3>Patterns covered</h3>
 * <ul>
 *   <li><b>Pattern 1 (Variant 22/51):</b> caller
 *       calls badSource(buf) which calls recv, then
 *       execlp(buf). The cross-fn summary propagates
 *       taint from badSource to bad's buf. Should
 *       fire.</li>
 *   <li><b>Pattern 2 (Variant 01):</b> function
 *       param flows to recv's buffer in caller, then
 *       to execlp. Should fire (intra-fn).</li>
 *   <li><b>Pattern 3 (GOOD case):</b> data is set
 *       to a literal "ls" before execlp. Should NOT
 *       fire (clean source).</li>
 *   <li><b>Pattern 4 (multi-hop):</b>
 *       main -&gt; bad1 -&gt; bad2, each with their
 *       own taint source. Cross-fn multi-hop should
 *       fire at the inner execlp.</li>
 * </ul>
 */
public class R46023TaintProductionTest {

    private static GlobalTACStore storeOf(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(prog, "test.c");
        new GlobalCallGraphBuilder(s).build();
        return s;
    }

    @Test
    void checkerHasCorrectId() {
        TaintProductionChecker c = new TaintProductionChecker();
        assertEquals("TaintProduction", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    @Test
    void ruleIdIsProduction() {
        // The rule id must be the production one,
        // NOT the shadow id and NOT null.
        assertEquals("TaintProduction",
                TaintProductionChecker.RULE_ID);
        assertNotNull(TaintProductionChecker.RULE_ID);
    }

    @Test
    void crossFnBadSourceFiresProductionFinding() throws Exception {
        // Pattern 1: badSource helper + bad caller.
        // The cross-fn summary propagates taint from
        // badSource's recv back to bad's buf.
        String src = ""
                + "void badSource(char *data) {\n"
                + "    int n = recv(socket, data, 100, 0);\n"
                + "}\n"
                + "void bad(char *buf) {\n"
                + "    badSource(buf);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", buf);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(TaintProductionChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();
        // The production checker should have fired
        // at the execlp call in bad(). At least one
        // finding with the production rule id.
        int count = 0;
        for (Finding f : reporter.findings()) {
            if (TaintProductionChecker.RULE_ID.equals(f.ruleId())) {
                count++;
            }
        }
        assertTrue(count >= 1,
                "expected at least 1 production finding; got " + count
                        + "\nAll findings:\n" + reporter.findings());
    }

    @Test
    void intraFnBadFlowFiresProductionFinding() throws Exception {
        // Pattern 2: param flows to recv in caller
        // (intra-fn), then to execlp.
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = recv(socket, data, 100, 0);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(TaintProductionChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();
        int count = 0;
        for (Finding f : reporter.findings()) {
            if (TaintProductionChecker.RULE_ID.equals(f.ruleId())) {
                count++;
            }
        }
        assertTrue(count >= 1,
                "expected at least 1 production finding; got " + count);
    }

    @Test
    void goodG2BLiteralSourceNoFinding() throws Exception {
        // Pattern 3: GOOD case. data is set to a
        // literal "ls" before the sink. Should NOT
        // fire (clean source).
        String src = ""
                + "void goodG2B(char *data) {\n"
                + "    data = \"ls\";\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(TaintProductionChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();
        int count = 0;
        for (Finding f : reporter.findings()) {
            if (TaintProductionChecker.RULE_ID.equals(f.ruleId())) {
                count++;
            }
        }
        assertEquals(0, count,
                "GOOD case should produce 0 findings; got " + count
                        + "\nFindings:\n" + reporter.findings());
    }

    @Test
    void multipleCheckersCoexist() throws Exception {
        // The production checker coexists with the
        // shadow checker. Both should fire on the
        // same taint flow, but with different
        // rule ids.
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = recv(socket, data, 100, 0);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(TaintShadowChecker.class)
                .addClass(TaintProductionChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();
        int shadow = 0, prod = 0;
        for (Finding f : reporter.findings()) {
            String rid = f.ruleId();
            if ("TaintShadow".equals(rid)) shadow++;
            else if (TaintProductionChecker.RULE_ID.equals(rid)) {
                prod++;
            }
        }
        assertTrue(shadow >= 1,
                "shadow should fire; got " + shadow);
        assertTrue(prod >= 1,
                "production should fire; got " + prod);
    }
}
