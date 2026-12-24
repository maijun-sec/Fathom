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

/**
 * CWE-606 single-file profile: which checkers fire on the GOOD
 * case (`goodB2G` — recv + sscanf + guarded for-loop)?
 *
 * Used to prioritize the R606-1 guard-walk integration. Aims
 * to identify the top 3-5 over-firing checkers, since 700 FP
 * are spread across 10+ checkers.
 */
public class Cwe606CheckerProfileTest {
    @Test
    void profileGoodB2G() throws Exception {
        // goodB2G = recv + sscanf + IF (n < MAX_LOOP) { for(...) }
        // (the GOOD case that fires 700 FP across 10+ checkers)
        Path p = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE606_Unchecked_Loop_Condition/"
                + "CWE606_Unchecked_Loop_Condition__char_connect_socket_01.c");
        Map<String, Integer> checkerCounts = new HashMap<>();
        Map<String, Integer> msgHeadCounts = new HashMap<>();
        // Profile: load the file, run analysis, group findings by
        // checker class. Since Finding has no checker class field,
        // group by message prefix (first 60 chars before first ':').
        String src = Files.readString(p);
        String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, p.toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        List<Finding> fs = reporter.findings();
        System.out.println("=== CWE606 goodB2G profile (char_connect_socket_01) ===");
        System.out.println("FINDINGS: " + fs.size());
        for (Finding f : fs) {
            String fn = f.function() == null ? "<null>" : f.function().name();
            String msg = f.message();
            // First 50 chars: "CheckerClassName: detailed msg"
            int colon = msg.indexOf(':');
            String head = colon > 0 ? msg.substring(0, Math.min(colon, 80)) : msg;
            // Group by first 30 chars to bucket related checkers
            String bucket = head.length() > 40 ? head.substring(0, 40) : head;
            msgHeadCounts.merge(bucket, 1, Integer::sum);
            // R606-C: print full msg for Tainted scalar findings
            if (msg.contains("Tainted") || msg.contains("tainted") || msg.contains("scalar")) {
                System.out.println("  [TAINT] fn=" + fn + " | " + msg);
            } else {
                System.out.println("  fn=" + fn + " | " + head);
            }
        }
        System.out.println();
        System.out.println("=== Top message buckets (sorted by count) ===");
        msgHeadCounts.entrySet().stream()
                .sorted((a, b) -> b.getValue().compareTo(a.getValue()))
                .forEach(e -> System.out.printf("  %4d  %s%n", e.getValue(), e.getKey()));
    }
}
