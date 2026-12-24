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
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R437 (2026-08-11) — CWE-191 same-width underflow regression
 * test. Exercises the same-width source path in
 * {@code IntegerOverflowChecker.doUnderflowQuery} which now
 * dispatches to {@code Z3Solver.checkSltSameWidth} (using
 * {@code mkBVSubNoUnderflow}) instead of the polarity-corrected
 * {@code checkSlt} (which is UNSAT for the same-width BAD case
 * because the BV32 wrap of {@code INT_MIN - 1} is {@code INT_MAX},
 * NOT {@code s< INT_MIN}).
 *
 * <p>Test corpus: {@code int_fscanf_sub_01} from CWE-191 s02.
 * This is the canonical same-width case:</p>
 * <ul>
 *   <li><b>BAD</b> {@code data = fscanf(); int result = data - 1;}
 *       — no guard. R437 should fire (1 finding on
 *       {@code CWE191_Integer_Underflow__int_fscanf_sub_01_bad}).</li>
 *   <li><b>GOOD B2G</b> {@code data = fscanf(); if (data > INT_MIN)
 *       { int result = data - 1; }} — guarded. R437 path conditions
 *       should suppress (0 findings on
 *       {@code CWE191_Integer_Underflow__int_fscanf_sub_01_goodB2G}).</li>
 *   <li><b>GOOD G2B</b> {@code data = -2; int result = data - 1;}
 *       — literal. R91-1 const propagator should suppress
 *       (0 findings on
 *       {@code CWE191_Integer_Underflow__int_fscanf_sub_01_goodG2B}).</li>
 * </ul>
 *
 * <p>Builds on R409 (narrowingSource flag) and R138 v2
 * (polarity correction). The dispatch in
 * {@code IntegerOverflowChecker.doUnderflowQuery} line 1161-1182
 * routes narrowingSource=true to the existing
 * {@code TacToZ3.checkSlt} path and narrowingSource=false to
 * the new {@code Z3Solver.checkSltSameWidth} path.</p>
 *
 * <p>Doc: {@code docs/R437-CWE191-SAME-WIDTH-DISPATCH-2026-08-11.md}</p>
 */
public class R437Cwe191SameWidthUnderflowTest {

    private static final String FILE_BAD = "CWE191_Integer_Underflow__int_fscanf_sub_01.c";
    private static final String ROOT = "D:/work/tools/testcase"
            + "/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
            + "/C/testcases/CWE191_Integer_Underflow/s02/";

    /**
     * Drive the AnalysisEngine with the IntegerOverflowChecker
     * only, so the per-function finding count is exactly the
     * CWE-191 outcome (not muddied by CWE-190 / OOB / taint
     * findings from other checkers).
     */
    private List<Finding> runFile(String filename) throws Exception {
        Path p = Path.of(ROOT + filename);
        Assumptions.assumeTrue(Files.isRegularFile(p), "missing: " + p);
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
     * R437 happy path: same-width BAD case (int fscanf sub 01 bad)
     * must fire. Pre-R437 (R409 same-width=false path), the
     * polarity-corrected checkSlt returned UNSAT for the BAD case
     * because the BV32 wrap of {@code INT_MIN - 1 = INT_MAX} is
     * NOT {@code s< INT_MIN}. R437 dispatches same-width to
     * {@code Z3Solver.checkSltSameWidth} which uses
     * {@code mkBVSubNoUnderflow} and correctly returns SAT
     * (Z3 picks {@code data = INT_MIN}, noUnderflow=false,
     * overflow=true).
     */
    @Test
    public void r437_sameWidthBadFires() throws Exception {
        List<Finding> findings = runFile(FILE_BAD);
        // Filter to CWE-191 underflow findings on the *_bad function.
        long badHits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("_bad")
                        && !f.function().name().endsWith("good")
                        && f.message() != null
                        && f.message().contains("underflow"))
                .count();
        assertTrue(badHits >= 1,
                "R437 expected same-width BAD to fire at least once, "
                        + "findings=" + findings.size()
                        + " badHits=" + badHits
                        + " messages=" + findings.stream()
                                .map(f -> f.function() == null ? "<null>"
                                        : f.function().name() + ":" + f.message())
                                .toList());
    }

    /**
     * R437 GOOD B2G: the {@code if (data > INT_MIN)} guard should
     * be picked up as a path condition, Z3 picks {@code data = INT_MIN+1},
     * the subtraction gives {@code INT_MIN}, mkBVSubNoUnderflow=true,
     * and the finding is suppressed. If this fires, R437 path
     * conditions regressed.
     */
    @Test
    public void r437_sameWidthGoodB2GSuppressed() throws Exception {
        List<Finding> findings = runFile(FILE_BAD);
        // The goodB2G function is static (file-local), but the
        // test runner's reporting may attribute to the file
        // regardless. Just check no finding on any goodB2G.
        long goodB2GHits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("goodB2G"))
                .count();
        assertEquals(0L, goodB2GHits,
                "R437 expected GOOD B2G to be suppressed, "
                        + "but got " + goodB2GHits + " finding(s): "
                        + findings.stream()
                                .filter(f -> f.function() != null
                                        && f.function().name().contains("goodB2G"))
                                .map(f -> f.function().name() + ":" + f.message())
                                .toList());
    }

    /**
     * R437 GOOD G2B: the literal {@code data = -2} propagator
     * should mark data as a constant; the subtraction {@code -2 - 1 = -3}
     * fits in int, mkBVSubNoUnderflow=true, suppressed. The
     * const-fold short-circuit in {@code IntegerOverflowChecker}
     * should bypass Z3 entirely, so no finding fires.
     */
    @Test
    public void r437_sameWidthGoodG2BSuppressed() throws Exception {
        List<Finding> findings = runFile(FILE_BAD);
        long goodG2BHits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("goodG2B"))
                .count();
        assertEquals(0L, goodG2BHits,
                "R437 expected GOOD G2B to be suppressed, "
                        + "but got " + goodG2BHits + " finding(s): "
                        + findings.stream()
                                .filter(f -> f.function() != null
                                        && f.function().name().contains("goodG2B"))
                                .map(f -> f.function().name() + ":" + f.message())
                                .toList());
    }

    /**
     * R437 sanity: narrowing case (char → int) must still fire
     * via the existing {@code TacToZ3.checkSlt} path. This
     * confirms the dispatch didn't break the narrowing branch.
     * The char source type promotes to int, the BV32 wrap of
     * {@code CHAR_MIN - 1 = -129} IS {@code s< CHAR_MIN (-128)},
     * so the polarity-corrected hypothesis is SAT and fires.
     */
    @Test
    public void r437_narrowingStillFires() throws Exception {
        // Use the same s01 char_fscanf_sub_01a.c that R138 v2
        // already used. Pre-R437: BAD fires (R138 v2 polarity
        // fix works for narrowing). Post-R437: same path,
        // unchanged behavior.
        String narrowRoot = "D:/work/tools/testcase"
                + "/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE191_Integer_Underflow/s01/";
        Path p = Path.of(narrowRoot
                + "CWE191_Integer_Underflow__char_fscanf_sub_01.c");
        Assumptions.assumeTrue(Files.isRegularFile(p), "missing: " + p);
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
        List<Finding> findings = reporter.findings();
        long badHits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("_bad")
                        && f.message() != null
                        && f.message().contains("underflow"))
                .count();
        assertTrue(badHits >= 1,
                "R437 narrowing path regressed: char_fscanf_sub_01a "
                        + "BAD should fire. findings=" + findings.size()
                        + " badHits=" + badHits);
    }
}
