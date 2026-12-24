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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * R607 — a def-chain cycle must not overflow the stack.
 *
 * <p>The DFA resolves a value by walking its definition chain
 * ({@code findSingleDef} matches a definition by (name, version)). If two
 * instructions define the SAME (name, version) pair, the chain can close a
 * cycle — {@code i_0 -> j_0 -> i_0} — and an unbounded recursive walk
 * overflows the stack.</p>
 *
 * <p>R607 fixed the producer side: a declaration now always mints a fresh
 * SSA version, so the merge Phi and a shadowing declaration can no longer
 * share a (name, version) (see
 * {@code R607ShadowingDeclTest} in the TAC module). This test pins the
 * consumer side: even if a cycle DOES appear in the IR — from a
 * hand-written TAC, a cached TAC from an older producer, or a future IR
 * change — the checker must degrade to "value unknown", not crash.</p>
 */
class R607DefChainCycleTest {

    private static TacProgram build(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    /**
     * Rewrite the FIRST assignment that defines {@code name} so that it
     * reads {@code fromName} instead of its original source. When
     * {@code fromName} is itself defined in terms of {@code name}, the
     * resulting def chain is a cycle.
     */
    private static void retargetFirstDef(TacProgram prog, String fnName,
                                         String name, String fromName) {
        TacOperand replacement = null;
        for (TacFunction fn : prog.functions()) {
            if (!fnName.equals(fn.name())) continue;
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar tv
                            && tv.name().equals(fromName)) {
                        replacement = a.target();
                    }
                }
            }
        }
        assertNotNull(replacement, "no definition of '" + fromName + "' to read from");
        for (TacFunction fn : prog.functions()) {
            if (!fnName.equals(fn.name())) continue;
            for (TacBasicBlock b : fn.blocks()) {
                List<TacInstruction> out = new ArrayList<>();
                boolean done = false;
                for (TacInstruction ins : b.instructions()) {
                    if (!done && ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar tv
                            && tv.name().equals(name)) {
                        out.add(new TacInstruction.Assign(a.target(), replacement));
                        done = true;
                    } else {
                        out.add(ins);
                    }
                }
                b.replaceInstructions(out);
            }
        }
    }

    private static void run(TacProgram prog) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "cyc.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.outOfBoundsOnly(), reporter);
        engine.run();
    }

    @Test
    void cyclicDefChainDoesNotOverflowTheStack() {
        // i_0 = 5; j_0 = i_0; arr[j_0] = 1;
        // Rewriting the first def of i_0 to read j_0 gives
        //   i_0 -> j_0 -> i_0
        // which is exactly the shape the Juliet CWE-121 "Flow Variant 31"
        // corpus produced before R607.
        TacProgram prog = build(
                "int main() {\n"
              + "    int arr[10];\n"
              + "    int i = 5;\n"
              + "    int j = i;\n"
              + "    arr[j] = 1;\n"
              + "    return arr[0];\n"
              + "}\n");
        retargetFirstDef(prog, "main", "i", "j");
        assertDoesNotThrow(() -> run(prog),
                "a cyclic def chain must degrade to 'unknown', not overflow the stack");
    }

    /**
     * The actual corpus shape that used to crash: the Juliet "Flow
     * Variant 31" pattern copies the value through a same-named local,
     * and the merge point's Phi used to share the shadowing
     * declaration's (name, version).
     */
    @Test
    void julietFlowVariant31ShapeRunsClean() {
        TacProgram prog = build(
                "void use(int);\n"
              + "int f(int c) {\n"
              + "    int data = -1;\n"
              + "    if (c) { data = 7; } else { data = 3; }\n"
              + "    {\n"
              + "        int dataCopy = data;\n"
              + "        int data = dataCopy;\n"
              + "        use(data);\n"
              + "    }\n"
              + "    return data;\n"
              + "}\n");
        assertDoesNotThrow(() -> run(prog));
    }

    @Test
    void theProducerNoLongerEmitsDuplicateDefinitions() {
        // The guard above is defence in depth; the real fix is that the
        // TAC builder never emits two definitions of one (name, version).
        TacProgram prog = build(
                "void use(int);\n"
              + "int f(int c) {\n"
              + "    int data = -1;\n"
              + "    if (c) { data = 7; } else { data = 3; }\n"
              + "    {\n"
              + "        int dataCopy = data;\n"
              + "        int data = dataCopy;\n"
              + "        use(data);\n"
              + "    }\n"
              + "    return data;\n"
              + "}\n");
        for (TacFunction fn : prog.functions()) {
            java.util.Map<String, Integer> counts = new java.util.LinkedHashMap<>();
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    TacOperand tgt = null;
                    if (ins instanceof TacInstruction.Assign a) tgt = a.target();
                    else if (ins instanceof TacInstruction.UnaryOp u) tgt = u.target();
                    else if (ins instanceof TacInstruction.BinaryOp bo) tgt = bo.target();
                    else if (ins instanceof TacInstruction.GetElementPtr g) tgt = g.target();
                    else if (ins instanceof TacInstruction.Cast c) tgt = c.target();
                    else if (ins instanceof TacInstruction.Call c) tgt = c.target();
                    else if (ins instanceof TacInstruction.Phi p) tgt = p.target();
                    if (tgt instanceof TacOperand.TacVar tv) {
                        counts.merge(tv.name() + "_" + tv.version(), 1, Integer::sum);
                    }
                }
            }
            for (var e : counts.entrySet()) {
                assertTrue(e.getValue() <= 1,
                        "function " + fn.name() + " defines " + e.getKey() + " "
                        + e.getValue() + " times; a duplicate definition makes the "
                        + "def chain cyclic");
            }
        }
    }
}
