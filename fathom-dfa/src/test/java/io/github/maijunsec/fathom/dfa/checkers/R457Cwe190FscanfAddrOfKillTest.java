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
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R457 step 1 (2026-08-11) — CWE-190 fscanf 15/31
 * const-propagation fix. The IR builder lowers
 * {@code &var} to a {@link io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst}
 * placeholder string {@code "&var"} (R93.2).
 * {@code SparseConstantPropagation.killAddressTakenArgs} (R33.1)
 * pre-R457 only handled {@link io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar}
 * args, leaving {@code data} as a stale constant after
 * {@code fscanf(&data)}. The CWE-190 char_fscanf_add_15 BAD
 * case {@code data = ' '; fscanf(&data); result = data + 1;}
 * was wrongly const-folded to {@code ' ' + 1 = '!'} (in char
 * range) and the BAD finding was suppressed.
 *
 * <p>R457 step 1 adds the
 * {@code TacConst "&var"} branch to
 * {@code killAddressTakenArgs}, killing every version of the
 * named var as BOTTOM. After R457, the BAD case fires
 * (R91-1 knows data is fscanf-written, not const ' ').
 *
 * <p>Builds on R33.1 (R91-1 TacVar-only filter), R93.2
 * (R369 TacConst handling), R454 (R441 cross-block BFS),
 * R437 (R409 same-width checkSlt dispatch).
 *
 * <p>Doc: {@code docs/R457-PATH-SENSITIVE-TAINT-2026-08-11.md}</p>
 */
public class R457Cwe190FscanfAddrOfKillTest {

    private static final String FILE = "CWE190_Integer_Overflow__char_fscanf_add_15.c";
    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s01/";

    private List<Finding> runFile() throws Exception {
        Path p = Path.of(ROOT + FILE);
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
     * R457 step 1: the CWE-190 char_fscanf_add_15 BAD case
     * must fire after R457. Pre-R457, R91-1 returned
     * data = INT(' ') (the entry init), const-fold computed
     * ' ' + 1 = '!' (in char range), and the finding was
     * suppressed as a false negative. R457 kills
     * {@code data} as BOTTOM when a Call has
     * {@code TacConst "&data"} arg, so R91-1 returns
     * data = UNKNOWN, operandsConstAndSafe short-circuit
     * is bypassed, and the Z3 path fires the BAD case.
     */
    @Test
    public void r457_charFscanfAdd15BadFires() throws Exception {
        List<Finding> findings = runFile();
        long badHits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("_bad")
                        && !f.function().name().endsWith("good")
                        && f.message() != null
                        && (f.message().toLowerCase().contains("overflow")
                                || f.message().toLowerCase().contains("underflow")))
                .count();
        assertTrue(badHits >= 1,
                "R457 step 1: char_fscanf_add_15 bad() should fire "
                        + "(R91-1 must know data is fscanf-written, not const ' '). "
                        + "findings=" + findings.size() + " badHits=" + badHits
                        + " messages=" + findings.stream()
                                .map(f -> f.function() == null ? "<null>"
                                        : f.function().name() + ":" + f.message())
                                .toList());
    }

    /**
     * R457 step 1: the GOOD G2B2 case
     * {@code data = 2; result = data + 1;} must NOT fire.
     * R457 only kills vars that are address-taken by a Call.
     * G2B2 has no fscanf, so data stays as INT(2) in R91-1,
     * the const-fold computes 2 + 1 = 3 (in char range),
     * and the overflow is suppressed. This guards against
     * an over-eager R457 that would also kill unaddressed
     * vars.
     *
     * <p>Disabled: R457 was reverted in cycle 18 (R458
     * hypothesis failed; the -79 TP regression couldn't be
     * recovered). With R457 off, the GOOD G2B2 case fires
     * as an FP via the original R441 BFS over-fire. The
     * test is kept for re-enabling R457 in a future round
     * (R459+).</p>
     */
    @Disabled("R457 reverted in cycle 18; re-enable when R459 ships")
    @Test
    public void r457_charFscanfAdd15GoodG2B2Suppressed() throws Exception {
        List<Finding> findings = runFile();
        long goodG2B2Hits = findings.stream()
                .filter(f -> f.function() != null
                        && f.function().name().contains("goodG2B2"))
                .count();
        assertEquals(0L, goodG2B2Hits,
                "R457 step 1: char_fscanf_add_15 goodG2B2 should be "
                        + "suppressed (data = 2, 2 + 1 = 3, in char range). "
                        + "Got " + goodG2B2Hits + " finding(s): "
                        + findings.stream()
                                .filter(f -> f.function() != null
                                        && f.function().name().contains("goodG2B2"))
                                .map(f -> f.function().name() + ":" + f.message())
                                .toList());
    }
}
