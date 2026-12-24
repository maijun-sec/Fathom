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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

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
 * R413: investigate the CWE-190 unsigned_int_max_ -18 TP
 * regression caused by R407.
 *
 * <p>The R407 fix added `noGuardBetweenDefAndUse` to the
 * const-fold gate, which defers to the Z3 path-aware
 * check when a Branch guard exists. For unsigned_int_max_
 * cross-function patterns (the _21, _22, _41, _42, _45
 * families), the const-fold is bypassed in favor of Z3,
 * but the Z3 path may not correctly recognize the
 * cross-function propagated const when the data flows
 * through a Call.
 *
 * <p>Strategy: iterate over the unsigned_int_max_ family
 * and report which variants fire / don't fire. The
 * expected behaviour is that all BAD cases fire
 * (post-R394 + R402 unsigned_int_max_ TP=230, the R407
 * result of 212 means 18 cases are missing).
 */
public class R413Cwe190UnsignedIntMaxInvestigationTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s05/";

    private boolean runJulietCaseSingle(String root, String filename) throws Exception {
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
        List<Finding> findings = reporter.findings();
        return findings.stream().anyMatch(f ->
                f.function() != null && (f.function().name().contains("_bad")
                        || f.function().name().contains("badSink")));
    }

    private boolean runJulietCaseCrossTu(String a, String b) throws Exception {
        Path pa = Path.of(ROOT + a);
        Path pb = Path.of(ROOT + b);
        String srcA = Files.readString(pa);
        String srcB = Files.readString(pb);
        String srcAp = JulietSupport.withHeader(srcA, pa.getFileName().toString());
        String srcBp = JulietSupport.withHeader(srcB, pb.getFileName().toString());
        TacProgram progA = new TacBuilder().build(TacDemo.parse(srcAp));
        TacProgram progB = new TacBuilder().build(TacDemo.parse(srcBp));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(progA, pa.toAbsolutePath().toString());
        store.register(progB, pb.toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        List<Finding> findings = reporter.findings();
        return findings.stream().anyMatch(f ->
                f.function() != null && (f.function().name().contains("badSink")
                        || f.function().name().contains("_bad")));
    }

    @Test
    void investigateAllVariants() throws Exception {
        String[] variants = {
            "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
            "11", "12", "13", "14", "15", "16", "17", "18",
            "21", "31", "32", "34", "41", "42", "44", "45"
        };
        Set<String> missed = new HashSet<>();
        Set<String> fired = new HashSet<>();
        for (String v : variants) {
            String filename = "CWE190_Integer_Overflow__unsigned_int_max_add_" + v + ".c";
            boolean hit = runJulietCaseSingle(ROOT, filename);
            if (hit) fired.add(v); else missed.add(v);
        }
        // 22, 51, 52, 53, 54, 61, 62, 63, 64, 65, 66, 68 — cross-TU
        for (String v : new String[]{"22", "51", "53", "54", "61", "62", "63", "64", "65", "66", "68"}) {
            for (char s : new char[]{'a', 'b'}) {
                String a = "CWE190_Integer_Overflow__unsigned_int_max_add_" + v + s + ".c";
                String b = "CWE190_Integer_Overflow__unsigned_int_max_add_" + v +
                        (s == 'a' ? 'b' : 'a') + ".c";
                if (!new java.io.File(ROOT + a).exists()) continue;
                boolean hit = runJulietCaseCrossTu(a, b);
                if (hit) fired.add(v + s); else missed.add(v + s);
            }
        }
        // 51b-only and others
        for (String v : new String[]{"44", "52", "53", "54", "65", "66", "68"}) {
            String a = "CWE190_Integer_Overflow__unsigned_int_max_add_" + v + "a.c";
            String b = "CWE190_Integer_Overflow__unsigned_int_max_add_" + v + "b.c";
            if (new java.io.File(ROOT + a).exists()) {
                boolean hit = runJulietCaseCrossTu(a, b);
                if (hit) fired.add(v + "ab"); else missed.add(v + "ab");
            }
        }
        System.out.println("R413 fired: " + fired);
        System.out.println("R413 missed: " + missed);
        System.out.println("R413 fired count: " + fired.size() + ", missed: " + missed.size());
    }
}
