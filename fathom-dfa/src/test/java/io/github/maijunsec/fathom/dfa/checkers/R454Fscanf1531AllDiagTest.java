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
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R454Fscanf1531AllDiagTest {

    @Test
    void fscanf_15_31_all() throws Exception {
        // test char_fscanf_add_15, char_fscanf_add_31, char_fscanf_postinc_15, char_fscanf_preinc_15, char_fscanf_preinc_31
        String[] cases = {
            "char_fscanf_add_15", "char_fscanf_add_31",
            "char_fscanf_postinc_15", "char_fscanf_preinc_15", "char_fscanf_preinc_31",
            "char_fscanf_square_15", "char_fscanf_square_31",
            "int_fscanf_add_15", "int_fscanf_add_31",
            "int_fscanf_postinc_15", "int_fscanf_postinc_31",
            "int_fscanf_preinc_15", "int_fscanf_preinc_31",
            "int_fscanf_square_15", "int_fscanf_square_31",
            "short_fscanf_add_15", "short_fscanf_add_31",
            "short_fscanf_multiply_15", "short_fscanf_multiply_31",
            "short_fscanf_postinc_15", "short_fscanf_postinc_31",
            "short_fscanf_preinc_15", "short_fscanf_preinc_31",
            "short_fscanf_square_15", "short_fscanf_square_31",
            "unsigned_int_fscanf_add_15", "unsigned_int_fscanf_add_31",
            "unsigned_int_fscanf_multiply_15", "unsigned_int_fscanf_multiply_31",
            "unsigned_int_fscanf_postinc_15", "unsigned_int_fscanf_postinc_31",
            "unsigned_int_fscanf_preinc_15", "unsigned_int_fscanf_preinc_31",
        };
        String[] roots = {
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
        };
        for (int i = 0; i < cases.length; i++) {
            String c = cases[i];
            String root = roots[i];
            // determine type: char/short/int/unsigned_int/int64_t
            String typePrefix;
            if (c.startsWith("char_")) typePrefix = "char_";
            else if (c.startsWith("short_")) typePrefix = "short_";
            else if (c.startsWith("unsigned_int_")) typePrefix = "unsigned_int_";
            else if (c.startsWith("int_")) typePrefix = "int_";
            else if (c.startsWith("int64_t_")) typePrefix = "int64_t_";
            else continue;
            String variant = c.substring(typePrefix.length()); // e.g. add_15
            String f = "CWE190_Integer_Overflow__" + c + ".c";
            Path p = Path.of(root + f);
            if (!p.toFile().exists()) {
                System.out.println("R454 " + c + ": file missing");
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
            int tp = 0;
            for (Finding f2 : reporter.findings()) {
                if (f2.function() != null && f2.function().name().contains("_bad")) {
                    tp++;
                }
            }
            System.out.println("R454 " + c + ": tp=" + tp + " (total=" + reporter.findings().size() + ")");
        }
    }
}
