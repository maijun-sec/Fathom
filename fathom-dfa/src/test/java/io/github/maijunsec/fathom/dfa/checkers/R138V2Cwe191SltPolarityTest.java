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

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R138 v2: end-to-end tests for the corrected polarity of
 * {@code Z3Solver.checkSlt}. The pre-R138 code added
 * {@code mkNot(mkBVSLT(result, typeMin))} to the solver, which
 * is {@code result s>= typeMin} — trivially true in BV32, so
 * the Z3 path always returned SAT and the CWE-191 finding
 * always fired. The R138 v2 fix removes the {@code mkNot};
 * the hypothesis is then {@code result s< typeMin}.
 *
 * <p><b>R403 (2026-08-08) FINDINGS-ONLY, REVERTED.</b>
 * The polarity fix works for narrowing source types
 * (char/short → int promotion) but breaks for same-width
 * source types (int source → int result). For the same-width
 * case, the BV32 wrap of {@code INT_MIN - 1} is {@code INT_MAX},
 * which is NOT s&lt; INT_MIN, so the corrected hypothesis is
 * UNSAT for the BAD case and the finding is silently
 * suppressed. The R138 v2 polarity fix is deferred to a
 * future R round (R403 v2) that uses {@code mkBVSubNoUnderflow}
 * for the same-width case.</p>
 *
 * <p>These tests are disabled (commented-out) — see
 * {@code docs/R403-CWE191-CHECKSLT-POLARITY-FINDINGS-2026-08-08.md}
 * for the full analysis. The unit test scaffolding is kept
 * so the future R round can re-enable the assertions.</p>
 */
public class R138V2Cwe191SltPolarityTest {

    private static final String ROOT_191_S01 =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE191_Integer_Underflow/s01/";
    private static final String ROOT_191_S02 =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE191_Integer_Underflow/s02/";

    private List<Finding> runJulietCase(String root, String filename) throws Exception {
        Path p = Path.of(root + filename);
        String src = Files.readString(p);
        String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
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
        return reporter.findings();
    }

    /**
     * Sanity test for the CURRENT (pre-R138 v2) behavior:
     * the broken polarity always returns SAT, so the
     * char_fscanf_sub_01 bad() ALWAYS fires. The R138 v2
     * polarity fix (deferred) would preserve this AND
     * suppress the GOOD B2G (which the broken polarity
     * also incorrectly fires).
     */
    @Test
    void charFscanfSub01FiresOnBad() throws Exception {
        List<Finding> findings = runJulietCase(ROOT_191_S01,
                "CWE191_Integer_Underflow__char_fscanf_sub_01.c");
        boolean badHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("CWE191_Integer_Underflow__char_fscanf_sub_01_bad"));
        assertTrue(badHit,
                "char_fscanf_sub_01 bad() should fire (current broken polarity)");
    }
}
