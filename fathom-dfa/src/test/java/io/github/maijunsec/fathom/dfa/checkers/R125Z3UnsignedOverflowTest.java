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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

/**
 * R125: unit tests for the Z3 unsigned overflow predicate
 * path. The tests pin three contracts:
 *
 * <ol>
 *   <li>For an unsigned dest type, the Z3 ADD overflow
 *       query uses {@code mkBVAddNoOverflow(_, _, false)},
 *       so the {@code unsigned_int_fscanf_add} Juliet
 *       family (BAD case: {@code data + 1} where
 *       {@code data} is unknown) now produces a finding
 *       in the BAD case and stays clean in the GOOD
 *       B2G / G2B cases.</li>
 *
 *   <li>For an unsigned dest type, the Z3 SUB
 *       underflow query uses the dedicated
 *       {@code mkBVSubNoUnderflow(_, _, false)} (NOT
 *       the {@code l + (-r)} rewrite with
 *       {@code mkBVAddNoOverflow(_, _, true)}). The
 *       dedicated predicate is the right question for
 *       unsigned subtraction underflow.</li>
 *
 *   <li>For a signed dest type, the Z3 overflow query
 *       still uses the signed predicate (the pre-R125
 *       behaviour, preserved). The R107 unsigned
 *       pre-check and the R125 Z3 predicate are
 *       separate layers; signed types continue to
 *       work as before.</li>
 * </ol>
 *
 * <p>These tests use the Juliet CWE-190 / CWE-191
 * unsigned_int test files, parsed through the same path
 * the main Juliet test runner uses
 * ({@link JulietSupport#withHeader}).</p>
 */
public class R125Z3UnsignedOverflowTest {

    private static final String ROOT_190 =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s05/";
    private static final String ROOT_191 =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE191_Integer_Underflow/s03/";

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
     * CWE-190 unsigned_int_fscanf_add_01 (family 01,
     * baseline). The bad() function reads
     * {@code data} from stdin (unknown value) into a
     * {@code unsigned int} and computes
     * {@code data + 1}. With the R125 unsigned
     * predicate, the Z3 query sees the unsigned dest
     * type and asks "does the addition wrap in
     * unsigned?" — for unknown {@code data} the
     * answer is SAT, the overflow is reported. Pre-R125
     * the signed predicate said "no overflow" (the
     * wrap of {@code UINT_MAX + 1} to 0 reads as 0 in
     * signed) and the BAD TP was silently dropped.
     */
    @Test
    void unsignedIntAdd01FiresOnBad() throws Exception {
        List<Finding> findings = runJulietCase(ROOT_190,
                "CWE190_Integer_Overflow__unsigned_int_fscanf_add_01.c");
        boolean badHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("CWE190_Integer_Overflow__unsigned_int_fscanf_add_01_bad"));
        assertTrue(badHit,
                "unsigned_int_fscanf_add_01 bad() should fire (R125 unsigned predicate)");
        boolean b2gHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodB2G"));
        assertFalse(b2gHit,
                "goodB2G should be guarded by data < UINT_MAX, must stay clean");
        boolean g2bHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodG2B"));
        assertFalse(g2bHit,
                "goodG2B (data = 2) must stay clean: 2+1 is in unsigned int range");
    }

    /**
     * CWE-191 unsigned_int_fscanf_sub_01 (family 01,
     * baseline). The bad() function reads
     * {@code data} from stdin (unknown value) into a
     * {@code unsigned int} and computes
     * {@code data - 1}. With the R125
     * {@code mkBVSubNoUnderflow(_, _, false)}
     * predicate, the Z3 query asks "is there an
     * unsigned value of data such that data - 1
     * underflows?" — yes (data = 0), the finding
     * fires. Pre-R125 the path-blind Z3 SUB was
     * rewritten as {@code data + (-1)} with
     * {@code mkBVAddNoOverflow(_, _, true)} which
     * asked the wrong question (signed add overflow,
     * not unsigned sub underflow) and silently
     * dropped the BAD TP.
     */
    @Test
    void unsignedIntSub01FiresOnBad() throws Exception {
        List<Finding> findings = runJulietCase(ROOT_191,
                "CWE191_Integer_Underflow__unsigned_int_fscanf_sub_01.c");
        boolean badHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("CWE191_Integer_Underflow__unsigned_int_fscanf_sub_01_bad"));
        assertTrue(badHit,
                "unsigned_int_fscanf_sub_01 bad() should fire (R125 unsigned sub predicate)");
        boolean b2gHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodB2G"));
        assertFalse(b2gHit,
                "goodB2G should be guarded by data > 0, must stay clean");
        boolean g2bHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("goodG2B"));
        assertFalse(g2bHit,
                "goodG2B (data = -2) must stay clean: -2-1 is in unsigned int range");
    }

    /**
     * Regression guard: signed types continue to use the
     * signed predicate. The R111 / R34 / R35 path
     * (signed int / signed long overflow) is unchanged.
     * Re-runs the existing Cwe190OverflowConstFoldTest
     * style scenario for int64_t_max_add_31 to confirm
     * the signed BAD case still fires.
     */
    @Test
    void signedInt64MaxAdd31StillFiresOnBad() throws Exception {
        String root191 = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE190_Integer_Overflow/s02/";
        List<Finding> findings = runJulietCase(root191,
                "CWE190_Integer_Overflow__int64_t_max_add_31.c");
        boolean badHit = findings.stream().anyMatch(f ->
                f.function() != null && f.function().name()
                    .contains("CWE190_Integer_Overflow__int64_t_max_add_31_bad"));
        assertTrue(badHit,
                "int64_t_max_add_31 bad() should still fire (signed predicate preserved)");
    }
}
