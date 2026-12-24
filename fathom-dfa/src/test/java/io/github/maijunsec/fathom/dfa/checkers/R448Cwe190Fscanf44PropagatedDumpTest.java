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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R448Cwe190Fscanf44PropagatedDumpTest {

    @Test
    void dump_44_propagated() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE190_Integer_Overflow/s05/";
        String f = "CWE190_Integer_Overflow__unsigned_int_fscanf_add_44.c";
        Path p = Path.of(root + f);
        if (!p.toFile().exists()) {
            System.out.println("R448: file missing " + p);
            return;
        }
        String src = Files.readString(p);
        String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, p.toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().equals("badSink")) continue;
            System.out.println("=== FUNCTION " + fn.name() + " r91Propagated ===");
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                    TaintChecker.r91PropagatedView(fn);
            if (env == null) {
                System.out.println("  env is null");
            } else {
                for (Map.Entry<TacOperand.TacVar, ConstantPropagation.ConstantValue> e
                        : env.entrySet()) {
                    System.out.println("  " + e.getKey() + " -> " + e.getValue());
                }
            }
        }
        List<Finding> findings = reporter.findings();
        System.out.println("R448: total=" + findings.size());
    }
}
