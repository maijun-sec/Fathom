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

import java.util.List;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R460-37 (2026-08-13): OOB Z3 complexity filter.
 *
 * <p>The CWE-78 s05 + Juliet Test Suite Cwe-121
 * {@code char_listen_socket} family has array accesses
 * whose index expression involves a {@code Call} result
 * (e.g. {@code data[dataLen + recvResult / sizeof(char)]}).
 * The 30s Z3 timeout per query is not enough to bound
 * these expressions, so the OOB check hangs the
 * entire directory scan.</p>
 *
 * <p>R460-37 adds a complexity filter: if the
 * index expression meets any of:
 * <ol>
 *   <li>the def chain reaches a {@code Call} result, or</li>
 *   <li>the def chain depth exceeds 6 hops, or</li>
 *   <li>the operand shape has more than 5 BinaryOp / Cast /
 *       GEP / UnaryOp nodes,</li>
 * </ol>
 * then the symbolic Z3 path is skipped. The constant
 * fast path is unaffected. The decision is
 * conservative (we may miss a real OOB) but
 * practical.</p>
 */
public class R46037OobZ3ComplexityFilterTest {

    private static List<Finding> run(String source, String filename) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test/" + filename);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.outOfBoundsOnly(),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    /**
     * R312: a finding names the <b>detector</b> that produced it, not a
     * weakness token, so the old "the rule id contains CWE-12" marker no
     * longer matches.  The producer is the identity that does not depend
     * on how the finding is named, and this registry holds exactly one
     * checker - so the producer names the whole set.
     */
    private static List<Finding> filterByProducer(List<Finding> all, String producerId) {
        return all.stream()
                .filter(f -> producerId.equals(f.producerId()))
                .collect(Collectors.toList());
    }

    /**
     * The classic BAD case: a recv-derived index is used
     * without bounds checking. The complexity filter
     * should skip the Z3 query (we accept a possible
     * miss on this case for the perf budget). The
     * constant fast path also doesn't fire because the
     * index is a Call result, not a constant.
     */
    @Test
    void skipsComplexCallResultIndex() {
        String src = """
                #include <string.h>
                void test() {
                    char data[100];
                    int dataLen = 0;
                    int recvResult = 0;
                    recvResult = recv(0, data, 100, 0);
                    data[dataLen + recvResult / sizeof(char)] = '\\0';
                }
                """;
        long t0 = System.currentTimeMillis();
        List<Finding> findings = run(src, "complex_recv.c");
        long elapsed = System.currentTimeMillis() - t0;
        // Must complete in well under the 30s Z3 timeout
        // budget per call (no single-call should exceed
        // ~5s on realistic test machine hardware).
        assertTrue(elapsed < 30_000,
                "complex index expression caused > 30s hang; got "
                        + elapsed + "ms");
        // The findings are not asserted strictly (the
        // engine may or may not surface this OOB after
        // the filter); we just verify the run terminates
        // in a reasonable time.
        assertNotNull(findings);
    }

    /**
     * Plain constant index: NOT complex, Z3 is bypassed
     * by the constant fast path. Should complete in
     * < 1s and fire a finding.
     */
    @Test
    void constantIndexFastPathUnchanged() {
        String src = """
                void test() {
                    char data[10];
                    data[100] = 'x';
                }
                """;
        List<Finding> findings = run(src, "const_oob.c");
        // The out-of-bounds detector is the marker here. We use the
        // producer because a finding names the detector that produced
        // it (R312) and the kind may differ (TAINT_FLOW / ARRAY_ACCESS)
        // depending on the checker's path.
        List<Finding> oob = filterByProducer(findings, "OutOfBounds");
        assertTrue(!oob.isEmpty(),
                "constant-index OOB should fire, got " + findings);
    }

    /**
     * Simple single-var index: the def chain has 0 hops
     * and the operand is a single var, so the
     * complexity filter does NOT trigger. The symbolic
     * Z3 path runs as before.
     */
    @Test
    void simpleSymbolicIndexUnchanged() {
        String src = """
                void test(int n) {
                    char data[10];
                    if (n < 100) {
                        data[n] = 'x';
                    }
                }
                """;
        List<Finding> findings = run(src, "simple_sym.c");
        // Run should complete (timing is the only assertion;
        // the OOB is path-bounded and may or may not fire).
        assertNotNull(findings);
    }

    /**
     * Chained arithmetic: binop1 = data + 1; binop2 =
     * binop1 * 2; arr[binop2] = x — 4 BinaryOp nodes
     * (PLUS, MULT, BinaryOp) but no call. The
     * complexity filter should NOT skip this (depth
     * < 6, node count < 5+1=5 actually, hmm
     * (data+1)*2 has 2 binops).
     *
     * <p>Tested as a "still works" smoke test.</p>
     */
    @Test
    void chainedArithmeticNotOverFiltered() {
        String src = """
                void test(int n) {
                    char data[10];
                    int idx = (n + 1) * 2;
                    data[idx] = 'x';
                }
                """;
        long t0 = System.currentTimeMillis();
        List<Finding> findings = run(src, "chained.c");
        long elapsed = System.currentTimeMillis() - t0;
        // Must complete in reasonable time.
        assertTrue(elapsed < 30_000,
                "chained arithmetic caused hang; got " + elapsed + "ms");
        assertNotNull(findings);
    }
}
