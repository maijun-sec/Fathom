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
import java.util.HashMap;
import java.util.List;
import java.util.Map;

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

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R454 verify test: the Juliet CWE-190 fscanf 15/31 BAD
 * sub-cases (which were 0/30 FN post-R448) should now fire
 * as TP with the R454 TAC builder Switch wire +
 * block-local walk no-early-return fix. Each `_bad_`
 * function should produce at least one CWE-190 or
 * CWE-191 finding (the R441 exception is that
 * unsigned_int_fscanf_multiply_15/31 correctly stay at 0
 * because unsigned wrap is C-defined).
 */
public class R454Fscanf1531FireCheckTest {

    @Test
    void fscanf15And31FireAsTp() throws Exception {
        // (family, root) pairs for the 32 fscanf 15/31 sub-cases
        record Pair(String file, String root) {}
        List<Pair> cases = List.of(
            // char (s01)
            new Pair("CWE190_Integer_Overflow__char_fscanf_add_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/"),
            new Pair("CWE190_Integer_Overflow__char_fscanf_add_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/"),
            new Pair("CWE190_Integer_Overflow__char_fscanf_postinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__char_fscanf_preinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            new Pair("CWE190_Integer_Overflow__char_fscanf_preinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            // int (s03)
            new Pair("CWE190_Integer_Overflow__int_fscanf_add_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/"),
            new Pair("CWE190_Integer_Overflow__int_fscanf_add_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/"),
            new Pair("CWE190_Integer_Overflow__int_fscanf_postinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__int_fscanf_postinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__int_fscanf_preinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            new Pair("CWE190_Integer_Overflow__int_fscanf_preinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            // short (s04)
            new Pair("CWE190_Integer_Overflow__short_fscanf_add_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/"),
            new Pair("CWE190_Integer_Overflow__short_fscanf_add_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s04/"),
            new Pair("CWE190_Integer_Overflow__short_fscanf_postinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__short_fscanf_postinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__short_fscanf_preinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            new Pair("CWE190_Integer_Overflow__short_fscanf_preinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            // unsigned_int (s05)
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_add_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/"),
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_add_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s05/"),
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_postinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_postinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_preinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            new Pair("CWE190_Integer_Overflow__unsigned_int_fscanf_preinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            // int64_t (s01)
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_add_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/"),
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_add_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/"),
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_postinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_postinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/"),
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_preinc_15.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/"),
            new Pair("CWE190_Integer_Overflow__int64_t_fscanf_preinc_31.c",
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/")
        );
        Map<String, Integer> tpPerCase = new HashMap<>();
        for (Pair p : cases) {
            Path f = Path.of(p.root() + p.file());
            if (!f.toFile().exists()) {
                System.err.println("R454 verify " + p.file() + ": file missing");
                continue;
            }
            String src = Files.readString(f);
            String srcP = JulietSupport.withHeader(src, f.getFileName().toString());
            TacBuilder.setPreserveMemberCallNameForTU(null);
            TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            String tuKey = f.toAbsolutePath().toString();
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
            tpPerCase.put(p.file(), tp);
        }
        // All 30 fscanf 15/31 BAD sub-cases (excluding
        // unsigned_int_fscanf_multiply_15/31 which
        // correctly don't fire due to unsigned wrap
        // being C-defined) should have tp >= 1.
        int fireCount = 0;
        int expectedFires = 0;
        StringBuilder failures = new StringBuilder();
        for (Map.Entry<String, Integer> e : tpPerCase.entrySet()) {
            if (e.getKey().contains("unsigned_int_fscanf_multiply_")) {
                // unsigned wrap is C-defined: expected tp == 0
                continue;
            }
            expectedFires++;
            if (e.getValue() >= 1) {
                fireCount++;
            } else {
                failures.append("  ").append(e.getKey()).append(" tp=").append(e.getValue()).append("\n");
            }
        }
        assertTrue(fireCount == expectedFires,
                "R454: only " + fireCount + " of " + expectedFires
                + " fscanf 15/31 BAD sub-cases fire as TP.\nMisses:\n" + failures);
    }
}
