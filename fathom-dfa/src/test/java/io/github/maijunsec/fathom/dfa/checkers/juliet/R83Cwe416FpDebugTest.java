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
 * R83 debug: locate the root cause of the false positives reported on
 * Cwe416 02.c goodB2G1 / goodB2G2. The 02 pattern is just
 * `if(1){ free(data); }` followed by `if(0){...} else {;}` -- strictly
 * speaking there is no use of data after free, so the UAF checker
 * should not report a finding.
 *
 * Suspected causes:
 *  1) The TAC builder generates Load instructions that access data
 *     for the `if(0){...}` branch too.
 *  2) After goodB2G1 calls free, heapModel lacks a proper
 *     "freed-only-this-block" semantic, so cross-function analysis
 *     pulls in a free from another TU.
 *  3) The else branch's comment is treated as an IR instruction.
 */
public class R83Cwe416FpDebugTest {

    @Test
    public void dumpCharMallocFree12GoodB2GIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_char_12.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodB2G")) continue;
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
    public void dumpCharMallocFree12BadFullIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_char_12.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            System.out.println("=== " + fn.name() + " ===");
            int idx = 0;
            for (var blk : fn.blocks()) {
                for (TacInstruction ins : blk.instructions()) {
                    String tag = "";
                    if (ins.toString().contains("free")) tag = " <<FREE>>";
                    if (ins.toString().contains("printLine")) tag += " <<PRINTLINE>>";
                    if (ins.toString().contains("data_2")) tag += " <<USES_DATA_2>>";
                    if (ins.toString().contains("data_3")) tag += " <<USES_DATA_3>>";
                    System.out.println("  [" + idx + "] " + blk.label() + " | "
                            + ins.getClass().getSimpleName() + ": " + ins + tag);
                    idx++;
                }
            }
        }
    }

    @Test
    public void dumpStructMallocFree01BadFullIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_struct_01.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            System.out.println("=== " + fn.name() + " ===");
            int idx = 0;
            for (var blk : fn.blocks()) {
                for (TacInstruction ins : blk.instructions()) {
                    String tag = "";
                    if (ins.toString().contains("free")) tag = " <<FREE>>";
                    if (ins.toString().contains("printStructLine")) tag += " <<PRINTSTRUCT>>";
                    if (ins.toString().contains("data_2")) tag += " <<USES_DATA_2>>";
                    if (ins.toString().contains("data_3")) tag += " <<USES_DATA_3>>";
                    System.out.println("  [" + idx + "] " + blk.label() + " | "
                            + ins.getClass().getSimpleName() + ": " + ins + tag);
                    idx++;
                }
            }
        }
    }

    @Test
    public void runCharMallocFree63FamilyFindings() throws IOException {
        // 63 = cross-TU pointer passing; bad() in 63a calls badSink
        // after free; badSink in 63b dereferences data via *dataPtr.
        // Expected: bad() is TP, goodB2G() has no free, but caller-freed
        // data passed to goodB2GSink does NOT count as UAF.
        // See how Cwe416 scores under family-bucket mode.
        java.util.List<String> files = java.util.Arrays.asList(
                "CWE416_Use_After_Free__malloc_free_char_63a.c",
                "CWE416_Use_After_Free__malloc_free_char_63b.c");
        for (String f : files) runOne("CWE416_Use_After_Free", f);
    }

    @Test
    public void runCharMallocFree64FamilyFindings() throws IOException {
        java.util.List<String> files = java.util.Arrays.asList(
                "CWE416_Use_After_Free__malloc_free_char_64a.c",
                "CWE416_Use_After_Free__malloc_free_char_64b.c");
        for (String f : files) runOne("CWE416_Use_After_Free", f);
    }

    @Test
    public void dumpCharMallocFree02BadFullIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_char_02.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            System.out.println("=== " + fn.name() + " ===");
            int idx = 0;
            for (var blk : fn.blocks()) {
                for (TacInstruction ins : blk.instructions()) {
                    String tag = "";
                    if (ins.toString().contains("free")) tag = " <<FREE>>";
                    if (ins.toString().contains("data_2")) tag += " <<USES_DATA_2>>";
                    if (ins.toString().contains("data_3")) tag += " <<USES_DATA_3>>";
                    if (ins.toString().contains("printLine")) tag += " <<PRINT>>";
                    System.out.println("  [" + idx + "] " + blk.label() + " | "
                            + ins.getClass().getSimpleName() + ": " + ins + tag);
                    idx++;
                }
            }
        }
    }

    @Test
    public void dumpCharMallocFree02GoodB2G1FullIR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_char_02.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodB2G1")) continue;
            System.out.println("=== " + fn.name() + " ===");
            int idx = 0;
            for (var blk : fn.blocks()) {
                for (TacInstruction ins : blk.instructions()) {
                    String tag = "";
                    if (ins.toString().contains("free")) tag = " <<FREE>>";
                    if (ins.toString().contains("data_2")) tag += " <<USES_DATA_2>>";
                    if (ins.toString().contains("data_3")) tag += " <<USES_DATA_3>>";
                    System.out.println("  [" + idx + "] " + blk.label() + " | "
                            + ins.getClass().getSimpleName() + ": " + ins + tag);
                    idx++;
                }
            }
        }
    }

    @Test
    public void dumpCharMallocFree02GoodB2G1IR() throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE416_Use_After_Free",
                "CWE416_Use_After_Free__malloc_free_char_02.c");
        if (!Files.isRegularFile(file)) { System.out.println("missing"); return; }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodB2G1") && !fn.name().contains("goodB2G2")) continue;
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
    public void runCharMallocFree02GoodB2G1Findings() throws IOException {
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_02.c");
    }

    @Test
    public void runCharMallocFree05GoodB2G1Findings() throws IOException {
        // 05 = never enters if(0){} (condition goes straight to else, do nothing)
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_05.c");
    }

    @Test
    public void runStructMallocFree01BadFindings() throws IOException {
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_struct_01.c");
    }

    @Test
    public void runCharMallocFree12GoodB2GFindingsOld() throws IOException {
        // 12 = single variant, just if(1){} then free directly, no if(0) branch at all
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_12.c");
    }

    @Test
    public void runCharMallocFree17GoodB2GFindings() throws IOException {
        // 17 = simple for-loop + free, validates the loop scenario
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_17.c");
    }

    @Test
    public void runCharMallocFree41GoodB2GFindings() throws IOException {
        // 41 = family-split a/b files, the Cwe416 22a/22b pattern
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_41a.c");
        runOne("CWE416_Use_After_Free", "CWE416_Use_After_Free__malloc_free_char_41b.c");
    }

    private void runOne(String cwe, String fileName) throws IOException {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", cwe, fileName);
        if (!Files.isRegularFile(file)) {
            System.out.println("not found: " + file);
            return;
        }
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, file.toAbsolutePath().toString());
        CheckerRegistry reg = DefaultCheckerRegistry.useAfterFreeOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings for " + fileName + " ===");
        for (Finding f : reporter.findings()) {
            String fn = f.function() == null ? "<null>" : f.function().name();
            String msg = f.message();
            String kind = f.kind() == null ? "<null>" : f.kind().name();
            System.out.println("  fn=" + fn + " kind=" + kind + " msg=" + msg);
        }
        // Dump free / access positions in each function
        System.out.println("=== Free + Load/Store/GEP positions per function ===");
        for (TacFunction fn : prog.functions()) {
            int idx = 0;
            int freeCount = 0;
            int accessCount = 0;
            for (var blk : fn.blocks()) {
                for (TacInstruction ins : blk.instructions()) {
                    if (ins instanceof TacInstruction.Free) {
                        freeCount++;
                        System.out.println("  [" + idx + "] FREE " + blk.label() + ": " + ins);
                    } else if (ins instanceof TacInstruction.Load
                            || ins instanceof TacInstruction.Store
                            || ins instanceof TacInstruction.GetElementPtr) {
                        accessCount++;
                        System.out.println("  [" + idx + "] ACCESS " + blk.label() + ": "
                                + ins.getClass().getSimpleName() + ": " + ins);
                    }
                    idx++;
                }
            }
            if (freeCount > 0 || accessCount > 0) {
                System.out.println("  fn=" + fn.name() + " frees=" + freeCount + " accesses=" + accessCount);
            }
        }
    }
}
