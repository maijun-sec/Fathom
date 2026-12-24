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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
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

public class R454cFscanfAdd15FireCheckTest {

    @Test
    void fscanfAdd15_zoomin() throws Exception {
        // Try fscanf_add_15 vs fscanf_square_15 to see what differs
        String[] cases = {
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/CWE190_Integer_Overflow__char_fscanf_add_15.c",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/CWE190_Integer_Overflow__char_fscanf_add_31.c",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/CWE190_Integer_Overflow__int_fscanf_add_15.c",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/CWE190_Integer_Overflow__short_fscanf_add_15.c",
        };
        for (String path : cases) {
            Path p = Path.of(path);
            if (!p.toFile().exists()) {
                System.out.println("R454c " + p.getFileName() + ": file missing");
                continue;
            }
            String src = Files.readString(p);
            String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
            TacBuilder.setPreserveMemberCallNameForTU(null);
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
            System.out.println("R454c " + p.getFileName() + ": findings=" + reporter.findings().size());
            for (Finding f2 : reporter.findings()) {
                String fnName = f2.function() == null ? "(null)" : f2.function().name();
                System.out.println("  finding: fn=" + fnName + " | " + f2);
            }
        }
    }
}
