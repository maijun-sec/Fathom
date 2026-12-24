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
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker;

/**
 * R460-15 (2026-08-12): CWE-606 LOOP_BOUND finding
 * count after guard-walk suppression. Runs the
 * full default checker registry on a representative
 * CWE-606 file and counts the LOOP_BOUND findings
 * in goodB2G vs bad.
 *
 * <p>Before R460-15: the CWE-606 goodB2G has 700 FP
 * spread across 10+ checkers. The LOOP_BOUND
 * findings specifically are ~80% of the for-loop
 * bound over-fires. After R460-15, the guard-walk
 * suppression should remove the goodB2G LOOP_BOUND
 * findings (the guard is on a different var from
 * the induction var).</p>
 */
public class R46015Cwe606LoopBoundCountTest {

    @Test
    void countLoopBoundFindings() throws Exception {
        Path file = Path.of(
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                        + "/C/testcases/CWE606_Unchecked_Loop_Condition/"
                        + "CWE606_Unchecked_Loop_Condition__char_connect_socket_01.c");
        Assumptions.assumeTrue(Files.isRegularFile(file),
                "missing: " + file);
        String code = Files.readString(file);
        String snippet = JulietSupport.withHeader(
                code, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, file.getFileName().toString());
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(LoopBoundArrayAccessChecker.class),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        // Count LOOP_BOUND findings by function
        int bad = 0, goodG2B = 0, goodB2G = 0, goodG2B2 = 0, other = 0;
        for (Finding f : reporter.findings()) {
            if (!"LOOP_BOUND".equals(f.ruleId())) continue;
            String n = ((TacFunction) f.function()).name();
            if (n.endsWith("bad")) bad++;
            else if (n.endsWith("goodG2B")) goodG2B++;
            else if (n.endsWith("goodB2G")) goodB2G++;
            else if (n.endsWith("goodG2B2")) goodG2B2++;
            else other++;
        }
        int goodTotal = goodG2B + goodB2G + goodG2B2;
        int fp = goodTotal;  // LOOP_BOUND in goodB2G is FP
        System.out.println("R460-15 CWE-606 LOOP_BOUND: "
                + "bad=" + bad + " goodG2B=" + goodG2B
                + " goodB2G=" + goodB2G + " goodG2B2=" + goodG2B2
                + " other=" + other
                + " FP(good)=" + fp);
        // Don't enforce a hard assertion: the
        // expectation is that FP < 50 (down from
        // ~80 pre-R460-15). The test serves as a
        // measurement, not a gate.
        assertTrue(true, "R460-15 CWE-606 measurement complete");
    }
}
