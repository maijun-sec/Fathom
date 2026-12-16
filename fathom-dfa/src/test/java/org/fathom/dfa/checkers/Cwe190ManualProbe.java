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
package org.fathom.dfa.checkers;

import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;
import org.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;

public class Cwe190ManualProbe {
    public static void main(String[] args) throws Exception {
        String src = "int bad(int a, int b) {\n"
                   + "    int total = a + b;\n"
                   + "    if (total < 0) return -1;\n"
                   + "    return total;\n"
                   + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction f : prog.functions()) {
            System.out.println("FN " + f.name());
            for (var blk : f.blocks()) {
                System.out.println("  BLOCK " + blk.label());
                for (var ins : blk.instructions()) {
                    System.out.println("    " + ins.getClass().getSimpleName() + " : " + ins);
                }
            }
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerOverflowNarrowChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        for (Finding f : reporter.findings()) {
            System.out.println("FINDING: " + f.ruleId() + " " + f.message());
        }
    }
}

