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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R111: Java long wrap silently approved LLONG_MAX + 1 as
 * "in long range" because the wrapped value is LLONG_MIN.
 * Same root cause as R108's underflow fix, but for the
 * PLUS path (CWE-190) and the three shared helpers
 * (operandsConstAndSafe, longConstOverflows, plus the new
 * overflowConstProvable companion to underflowConstProvable).
 *
 * <p>Each test below parses the Juliet source via
 * {@link JulietSupport#withHeader} (the same path the
 * main Juliet test runner uses) and asserts that the
 * expected BAD family function fires a finding, while the
 * GOOD B2G / G2B family functions stay clean.</p>
 */
public class Cwe190OverflowConstFoldTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s02/";

    private List<Finding> runJulietCase(String filename) throws Exception {
        Path p = Path.of(ROOT + filename);
        String src = Files.readString(p);
        String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcForParse));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = p.toAbsolutePath().toString();
        store.register(prog, tuKey);
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        return reporter.findings();
    }

    /** Family 31: intra-function with shadowing inner-scope
     *  (data = LLONG_MAX; dataCopy = data; data = dataCopy; result = data + 1).
     *  BAD must fire, G2B / B2G must stay clean. */
    @Test
    void int64MaxAdd31FiresOnBad() throws Exception {
        List<Finding> findings = runJulietCase(
                "CWE190_Integer_Overflow__int64_t_max_add_31.c");
        // Sanity: BAD fired.
        boolean badHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("CWE190_Integer_Overflow__int64_t_max_add_31_bad"));
        assertTrue(badHit, "int64_t_max_add_31 bad() should fire (LLONG_MAX+1 signed overflow)");
        // Sanity: B2G is suppressed by the if(data < LLONG_MAX) guard.
        boolean b2gHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodB2G"));
        assertFalse(b2gHit, "goodB2G should be guarded by data < LLONG_MAX, must stay clean");
        // Sanity: G2B has data = 2, const-fold approves 2+1 as in-range.
        boolean g2bHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodG2B"));
        assertFalse(g2bHit, "goodG2B (data = 2) must stay clean: 2+1 is in int64_t range");
    }

    /** Family 41: cross-function return value.  bad() returns
     *  LLONG_MAX, badSink() does result = data + 1.  The R98
     *  cross-TU propagation should hand the constant through. */
    @Test
    void int64MaxAdd41FiresOnBad() throws Exception {
        List<Finding> findings = runJulietCase(
                "CWE190_Integer_Overflow__int64_t_max_add_41.c");
        // Debug: print what we found.
        for (Finding f : findings) {
            System.err.println("    [41] finding: " + f.message()
                    + " in " + (f.function() == null ? "<null>" : f.function().name()));
        }
        // R111: the binop lives in badSink (the cross-function
        // helper), not in the bad() entry point. R98 propagates
        // LLONG_MAX from bad() to badSink's data parameter and
        // the R111 Math.addExact fix correctly identifies
        // LLONG_MAX + 1 as signed overflow.
        boolean sinkHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("badSink"));
        boolean badEntryHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("int64_t_max_add_41_bad"));
        assertTrue(sinkHit,
                "int64_t_max_add_41 badSink should fire (LLONG_MAX+1 from R98-propagated arg)");
        // Sanity: B2G guarded by data < LLONG_MAX must stay clean.
        boolean b2gHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("int64_t_max_add_41_goodB2GSink"));
        assertFalse(b2gHit, "goodB2GSink should be guarded, must stay clean");
    }

    /** Family 22: cross-TU.  a() sets data = LLONG_MAX, b() does
     *  data + 1 in badSink.  The R98 cross-TU propagation should
     *  hand the constant through and the R111 const-fold fix
     *  should fire the TP in badSink.  Both 22a and 22b must be
     *  registered in the same store for the cross-TU propagation
     *  to fire. */
    @Test
    void int64MaxAdd22FiresOnBad() throws Exception {
        Path p22a = Path.of(ROOT
                + "CWE190_Integer_Overflow__int64_t_max_add_22a.c");
        Path p22b = Path.of(ROOT
                + "CWE190_Integer_Overflow__int64_t_max_add_22b.c");
        String src22a = Files.readString(p22a);
        String src22b = Files.readString(p22b);
        String srcA = JulietSupport.withHeader(src22a, p22a.getFileName().toString());
        String srcB = JulietSupport.withHeader(src22b, p22b.getFileName().toString());
        TacProgram progA = new TacBuilder().build(TacDemo.parse(srcA));
        TacProgram progB = new TacBuilder().build(TacDemo.parse(srcB));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(progA, p22a.toAbsolutePath().toString());
        store.register(progB, p22b.toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        List<Finding> findings = reporter.findings();
        for (Finding f : findings) {
            System.err.println("    [22] finding: " + f.message()
                    + " in " + (f.function() == null ? "<null>" : f.function().name()));
        }
        boolean sinkHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("badSink"));
        assertTrue(sinkHit,
                "int64_t_max_add_22 badSink should fire (LLONG_MAX+1 from R98-propagated arg)");
    }
}
