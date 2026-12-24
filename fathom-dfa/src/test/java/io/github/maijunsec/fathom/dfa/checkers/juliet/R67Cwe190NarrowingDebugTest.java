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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R67 debug: dump IR for char_max_add / char_fscanf_add / char_rand_add
 * Cwe190 s01 BAD cases to identify why R66 narrowing check is
 * suppressing some BAD cases. R66 doc says 3 TPs were lost
 * (in char_max / char_fscanf / char_rand each -1).
 */
public class R67Cwe190NarrowingDebugTest {

    @Test
    public void dumpCharMaxAddBadIR() throws IOException {
        Path root = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE190_Integer_Overflow");
        for (String sub : new String[]{"s01"}) {
            for (String variant : new String[]{
                    "char_max_add_01", "char_fscanf_add_01", "char_rand_add_01"}) {
                Path file = root.resolve(sub).resolve(
                        "CWE190_Integer_Overflow__" + variant + ".c");
                if (!Files.isRegularFile(file)) continue;
                String src = Files.readString(file);
                String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
                TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
                System.out.println("---- " + sub + "/" + variant + " ----");
                for (TacFunction fn : prog.functions()) {
                    if (!fn.name().contains("bad")) continue;
                    System.out.println("=== " + fn.name() + " ===");
                    for (var blk : fn.blocks()) {
                        System.out.println("BLOCK " + blk.label()
                                + " preds=" + blk.predecessors()
                                + " succs=" + blk.successors());
                        for (TacInstruction ins : blk.instructions()) {
                            System.out.println("  "
                                    + ins.getClass().getSimpleName() + ": " + ins);
                        }
                    }
                }
            }
        }
    }

    @Test
    public void runCharMaxAddBadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_max_add_01");
    }

    @Test
    public void runCharFscanfAddBadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_fscanf_add_01");
    }

    @Test
    public void runCharRandAddBadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_rand_add_01");
    }

    @Test
    public void runCharFscanfAdd12BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_fscanf_add_12");
    }

    @Test
    public void runCharFscanfAdd01BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_fscanf_add_01");
    }

    @Test
    public void runCharMaxAdd12BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_max_add_12");
    }

    @Test
    public void runCharRandAdd12BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_rand_add_12");
    }

    @Test
    public void dumpShortFscanfAdd01BadIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE190_Integer_Overflow", "s04",
                "CWE190_Integer_Overflow__short_fscanf_add_01.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad") && !fn.name().contains("goodB2G")) continue;
            System.out.println("=== " + fn.name() + " ===");
            for (var blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label()
                        + " preds=" + blk.predecessors()
                        + " succs=" + blk.successors());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
    }

    @Test
    public void runShortFscanfAdd01BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "short_fscanf_add_01", "s04");
    }

    @Test
    public void runShortFscanfAdd12BadFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "short_fscanf_add_12", "s04");
    }

    @Test
    public void runShortFscanfAdd01Findings() throws IOException {
        runOne("CWE190_Integer_Overflow", "short_fscanf_add_01", "s04");
    }

    private void runOne(String cwe, String variant, String sub) throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", cwe, sub,
                "CWE190_Integer_Overflow__" + variant + ".c");
        if (!Files.isRegularFile(file)) {
            System.out.println("not found: " + file);
            return;
        }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        CheckerRegistry reg = DefaultCheckerRegistry.integerOverflowOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings for " + variant + " ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
    }

    @Test
    public void runCharMaxAddGoodG2BFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_max_add_01_goodG2B");
    }

    @Test
    public void runCharMaxAddGoodB2GFindings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_max_add_01_goodB2G");
    }

    @Test
    public void runCharMaxAddGoodB2G2Findings() throws IOException {
        runOne("CWE190_Integer_Overflow", "char_max_add_01_goodB2G2");
    }

    private void runOne(String cwe, String variant) throws IOException {
        runOne(cwe, variant, "s01");
    }
}
