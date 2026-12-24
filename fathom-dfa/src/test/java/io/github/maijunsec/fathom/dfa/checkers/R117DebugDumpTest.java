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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R117DebugDumpTest {

    @Test
    void dumpForLoopCFG() {
        String src = "void test() { int i = 0; for (;;) { i = i + 1; } }";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            System.err.println("Function: " + fn.name());
            for (var b : fn.blocks()) {
                System.err.println("  Block: " + b.label() + " succ=" + b.successors());
                for (TacInstruction ins : b.instructions()) {
                    System.err.println("    " + ins);
                }
            }
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.codeQualityOnly(),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        for (Finding f : reporter.findings()) {
            System.err.println("Finding: " + f.message() + " kind=" + f.kind() + " sev=" + f.severity());
        }
    }

    @Test
    void dumpWhileOneCFG() {
        String src = "void test() { while (1) { int x = 0; (void)x; } }";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            System.err.println("Function: " + fn.name());
            for (var b : fn.blocks()) {
                System.err.println("  Block: " + b.label() + " succ=" + b.successors());
                for (TacInstruction ins : b.instructions()) {
                    System.err.println("    " + ins);
                }
            }
        }
    }

    @Test
    void dumpDeadCodeCFG() {
        String src = "int test(int x) { if (x > 0) return 1; else return -1; return 99; }";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            System.err.println("Function: " + fn.name());
            for (var b : fn.blocks()) {
                System.err.println("  Block: " + b.label() + " succ=" + b.successors());
                for (TacInstruction ins : b.instructions()) {
                    System.err.println("    " + ins);
                }
            }
        }
    }
}
