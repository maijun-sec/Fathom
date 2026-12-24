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
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.*;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.*;
import io.github.maijunsec.fathom.dfa.solver.*;
import io.github.maijunsec.fathom.dfa.cg.*;
import io.github.maijunsec.fathom.reporter.*;
import java.util.List;

public class R117Debug {
    public static void main(String[] args) {
        String src = "void test() { int i = 0; for (;;) { i = i + 1; } }";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test.c");
        for (TacFunction fn : prog.functions()) {
            System.out.println("Function: " + fn.name());
            for (TacBasicBlock b : fn.blocks()) {
                System.out.println("  Block: " + b.label() + " succ=" + b.successors());
                for (TacInstruction ins : b.instructions()) {
                    System.out.println("    " + ins);
                }
            }
        }
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, DefaultCheckerRegistry.codeQualityOnly(), reporter, new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();
        for (Finding f : reporter.findings()) {
            System.out.println("Finding: " + f.message() + " kind=" + f.kind() + " sev=" + f.severity());
        }
    }
}
