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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R270: the out-of-bounds checker has to read a merged index from the
 * edge that actually runs.
 *
 * <p>The TAC emits a {@code Phi} at every join, and a merge Phi's value
 * is the value ONE of its incoming edges delivers. Translating the Phi
 * with ALL of its incoming edges yields an {@code ite} over a fresh
 * boolean selector, so the solver is free to pick the value of an edge
 * that never runs.</p>
 *
 * <p>The Juliet goodG2B variants are exactly that shape:</p>
 *
 * <pre>{@code
 *   data = -1;
 *   if (0) { printLine("dead"); }   // never runs
 *   else { data = 7; }
 *   if (data >= 0) { printIntLine(buffer[data]); }
 * }</pre>
 *
 * <p>With the whole incoming set in the query the solver picked the dead
 * arm's {@code -1} and reported an out-of-bounds access on a buffer
 * index that is really {@code 7}. The fix restricts the query to the
 * live edges &mdash; the same shape the integer-overflow checker uses
 * (see {@code IntegerOverflowChecker.addDefConstraints}).</p>
 *
 * <p>The tests below pin the behaviour and, so that the first one
 * cannot pass for the wrong reason, pin the shape it relies on: the
 * merge really has to emit a Phi with two incoming edges.</p>
 */
class R270MergePhiIndexTest {

    private static final String DECLS =
            "extern void printLine(const char *);\n"
            + "extern void printIntLine(int);\n";

    /**
     * The Juliet goodG2B shape: the index reaches the sink through a
     * merge whose dead arm carries an out-of-bounds value.
     *
     * @param liveValue the value the live arm writes
     */
    private static String mergeSource(String liveValue) {
        return """
                void viaMerge() {
                    int data;
                    int buffer[10];
                    data = -1;
                    if (0) {
                        printLine("dead");
                    } else {
                        data = %s;
                    }
                    if (1) {
                        if (data >= 0) {
                            printIntLine(buffer[data]);
                        }
                    }
                }
                """.formatted(liveValue);
    }

    private static TacProgram build(String body) {
        return new TacBuilder().build(TacDemo.parse(DECLS + body));
    }

    private static List<Finding> runOutOfBounds(String body) {
        TacProgram prog = build(body);
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.outOfBoundsOnly(), reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    private static List<String> messagesOf(List<Finding> findings, String fnName) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.function() == null) continue;
            if (!fnName.equals(f.function().name())) continue;
            out.add(f.message() == null ? "" : f.message());
        }
        return out;
    }

    // ────────────── the shape the fix relies on ──────────────

    /**
     * The merge really has to produce a Phi with two incoming edges.
     *
     * <p>Without this the next test would pass for the wrong reason: a
     * TAC that stopped emitting the merge would make the out-of-bounds
     * query trivially safe, and the test would no longer be a gate on
     * the fix.</p>
     */
    @Test
    void theMergeEmitsAPhiWithBothIncomingEdges() {
        TacProgram prog = build(mergeSource("7"));
        TacFunction fn = prog.functions().get(0);
        TacInstruction.Phi dataPhi = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Phi ph
                        && ph.target() instanceof TacOperand.TacVar tv
                        && "data".equals(tv.name())) {
                    dataPhi = ph;
                }
            }
        }
        assertNotNull(dataPhi, "expected a merge Phi for 'data' in viaMerge");
        assertEquals(2, dataPhi.incoming().size(),
                "expected the merge Phi to carry both edges, got: "
                        + dataPhi.incoming());
        // The two edges come from different predecessors, and they
        // carry the two SSA versions of 'data': the value written
        // BEFORE the branch (the dead arm's -1) and the one the else
        // arm writes. The dead edge's value is what the solver used
        // to pick.
        java.util.Set<String> preds = new java.util.LinkedHashSet<>();
        java.util.Set<Integer> versions = new java.util.LinkedHashSet<>();
        for (TacInstruction.Phi.Incoming inc : dataPhi.incoming()) {
            preds.add(inc.predecessorLabel());
            if (inc.source() instanceof TacOperand.TacVar sv) {
                assertEquals("data", sv.name(),
                        "expected the merge to carry 'data', got: " + sv);
                versions.add(sv.version());
            }
        }
        assertEquals(2, preds.size(),
                "expected the merge to carry two different edges, got: " + preds);
        assertEquals(2, versions.size(),
                "expected the merge to carry the two SSA versions of 'data', "
                        + "got: " + versions);
    }

    // ────────────── behaviour ──────────────

    /**
     * The index comes from the live arm, so it is in bounds: the dead
     * arm's value must not be able to make the solver report an
     * out-of-bounds access.
     */
    @Test
    void anIndexTakenFromTheLiveArmIsNotReported() {
        List<Finding> findings = runOutOfBounds(mergeSource("7"));
        List<String> messages = messagesOf(findings, "viaMerge");
        assertTrue(messages.isEmpty(),
                "expected no out-of-bounds finding, got: " + messages);
    }

    /**
     * Negative control: when the LIVE arm writes an out-of-bounds
     * index the checker still has to report it. A fix that only
     * silenced the merge would lose the true positive.
     */
    @Test
    void anOutOfBoundsIndexTakenFromTheLiveArmIsStillReported() {
        List<Finding> findings = runOutOfBounds(mergeSource("20"));
        List<String> messages = messagesOf(findings, "viaMerge");
        assertTrue(!messages.isEmpty(),
                "expected the live arm's out-of-bounds index to be reported");
    }
}
