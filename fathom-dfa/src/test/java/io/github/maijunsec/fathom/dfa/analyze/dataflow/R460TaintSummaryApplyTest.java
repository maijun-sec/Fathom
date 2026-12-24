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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-4d (2026-08-11): tests for
 * {@link TaintCrossFunctionAnalyzer} — the
 * summary-based cross-function taint analyzer.
 *
 * <p>Verifies the badSource pattern (caller → helper
 * → recv → caller) works end-to-end:</p>
 * <ul>
 *   <li>Phase 1: badSource's summary captures
 *       taintEffects["data"] = TAINTED.</li>
 *   <li>Phase 2: at the badSource(buf) call site,
 *       caller's buf is updated to TAINTED.</li>
 *   <li>Subsequent sink (e.g. execlp) sees a
 *       tainted arg.</li>
 * </ul>
 */
public class R460TaintSummaryApplyTest {

    @Test
    void badSourcePatternPropagatesTaintToCaller() throws Exception {
        // The badSource pattern from Juliet CWE-78 _61.
        // badSource taints data via recv. bad() calls
        // badSource(buf) and uses buf at sink.
        String src = ""
                + "void badSource(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n"
                + "void bad() {\n"
                + "    char buf[100];\n"
                + "    badSource(buf);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", buf);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction badFn = null;
        for (TacFunction f : prog.functions()) {
            if ("bad".equals(f.name())) badFn = f;
        }
        assertNotNull(badFn);

        // Run summary-based cross-fn analysis.
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog),
                        new TaintFlowTransfer(),
                        Set.of("user_recv"));

        // After analysis, the caller's `buf` should
        // be tainted (via badSource's summary).
        Map<TacOperand.TacVar, TaintValue> badFacts = result.get(badFn);
        assertNotNull(badFacts, "no facts for bad()");
        // Find a var named "buf" (TAC may rename it).
        TacOperand.TacVar bufVar = null;
        for (TacOperand.TacVar v : badFacts.keySet()) {
            if (v.name().startsWith("buf")) {
                if (v.version() == 0) {
                    bufVar = v;
                    break;
                }
                if (bufVar == null) bufVar = v;
            }
        }
        assertNotNull(bufVar, "buf var not found in bad()");
        TaintValue bufFact = badFacts.get(bufVar);
        // The key assertion: buf is tainted via the
        // badSource summary's back-propagation.
        assertNotNull(bufFact, "no fact for buf");
        assertTrue(bufFact.isTainted(),
                "buf should be tainted via badSource summary; got "
                        + bufFact);
        if (bufFact.source != null) {
            // The source should be the recv call
            // inside badSource.
            assertEquals("user_recv",
                    bufFact.source.sourceCallee(),
                    "taint should originate from user_recv");
        }
    }

    @Test
    void badSourcePatternDoesNotPropagateWhenHelperIsClean()
            throws Exception {
        // The goodG2B pattern: badSource doesn't
        // call any source. The caller's buf should
        // remain CLEAN.
        String src = ""
                + "void goodSource(char *data) {\n"
                + "    data = \"ls\";\n"
                + "}\n"
                + "void goodG2B() {\n"
                + "    char buf[100];\n"
                + "    goodSource(buf);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", buf);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction goodFn = null;
        for (TacFunction f : prog.functions()) {
            if ("goodG2B".equals(f.name())) goodFn = f;
        }
        assertNotNull(goodFn);

        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog),
                        new TaintFlowTransfer(),
                        Set.of("user_recv"));

        Map<TacOperand.TacVar, TaintValue> goodFacts = result.get(goodFn);
        assertNotNull(goodFacts);
        // buf should NOT be tainted (no source in helper)
        TacOperand.TacVar bufVar = null;
        for (TacOperand.TacVar v : goodFacts.keySet()) {
            if (v.name().startsWith("buf")) {
                if (v.version() == 0) {
                    bufVar = v;
                    break;
                }
                if (bufVar == null) bufVar = v;
            }
        }
        assertNotNull(bufVar);
        TaintValue bufFact = goodFacts.get(bufVar);
        // buf is CLEAN (helper has no source).
        if (bufFact != null) {
            assertTrue(bufFact.isClean() || bufFact.isTop(),
                    "goodG2B buf should be CLEAN/TOP; got " + bufFact);
        }
    }

    @Test
    void summaryApplyIteratesUntilFixpoint() throws Exception {
        // Multi-hop cross-fn: a → b → c (where c
        // taints c's data via recv, b passes b's
        // data to c, a passes a's data to b).
        // The fixpoint iteration should propagate
        // taint through both hops.
        String src = ""
                + "void c(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n"
                + "void b(char *data) {\n"
                + "    c(data);\n"
                + "}\n"
                + "void a() {\n"
                + "    char buf[100];\n"
                + "    b(buf);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", buf);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction aFn = null;
        for (TacFunction f : prog.functions()) {
            if ("a".equals(f.name())) aFn = f;
        }
        assertNotNull(aFn);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog),
                        new TaintFlowTransfer(),
                        Set.of("user_recv"));
        // a's buf should be tainted (via b → c → recv)
        Map<TacOperand.TacVar, TaintValue> aFacts = result.get(aFn);
        TacOperand.TacVar bufVar = null;
        for (TacOperand.TacVar v : aFacts.keySet()) {
            if (v.name().startsWith("buf")) {
                bufVar = v;
                break;
            }
        }
        assertNotNull(bufVar);
        TaintValue bufFact = aFacts.get(bufVar);
        assertTrue(bufFact.isTainted(),
                "a's buf should be tainted via b→c→recv; got "
                        + bufFact);
    }

    @Test
    void summaryHandlesUnknownCallee() throws Exception {
        // When the callee is not in the program
        // (e.g. library function), the analyzer
        // should fall back to no summary.
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    unknown_function(data);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction badFn = null;
        for (TacFunction f : prog.functions()) {
            if ("bad".equals(f.name())) badFn = f;
        }
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        // Should not crash on unknown callee
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(List.of(prog),
                        new TaintFlowTransfer(),
                        Set.of("user_recv"));
        assertNotNull(result);
        assertNotNull(result.get(badFn));
    }
}
