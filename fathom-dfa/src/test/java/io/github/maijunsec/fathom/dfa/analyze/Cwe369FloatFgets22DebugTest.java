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
package io.github.maijunsec.fathom.dfa.analyze;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;

/**
 * R102: debug the CWE-369 float_fgets_22a goodG2B case.
 * The goodG2B body is:
 *   float data;
 *   data = 0.0F;
 *   data = 2.0F;
 *   CWE369_..._goodG2BSink(data);   // cross-TU call
 * The goodG2BSink is in 22b.c. We expect:
 *   - R91-1 in goodG2B: data = FLOAT(2.0)
 *   - R91-2 pre-scan: goodG2BSink's data param = FLOAT(2.0)
 *   - DBZ isDivisorConstNonZero: returns true (non-zero)
 *   - Finding is suppressed
 * Currently the finding is reported, so something in the chain breaks.
 */
public class Cwe369FloatFgets22DebugTest {

    @Test
    public void dumpFloatFgets42GoodG2B() throws IOException {
        // R102: 42-family goodG2B has return-value
        // propagation pattern
        //   data = goodG2BSource(data);
        // where goodG2BSource returns `data` (which
        // it set to 2.0F). After R102, the cross
        // pre-scan should report the caller's `data`
        // as FLOAT(2.0) and the DBZ short-circuit
        // should suppress.
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_42.c");
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "42.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.divideByZeroOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== 42 family goodG2B findings ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
        // Dump goodG2B's IR.
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodG2B")) continue;
            System.out.println("=== " + fn.name() + " IR ===");
            for (var blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
        // Dump the cross pre-scan for goodG2BSource.
        CrossFunctionConstantPropagation.resetForTest();
        var result = CrossFunctionConstantPropagation.ensurePrescanned(store);
        System.out.println("=== 42 family cross view ===");
        for (var e : result.entrySet()) {
            System.out.println("FN: " + e.getKey().name());
            for (var e2 : e.getValue().entrySet()) {
                System.out.println("  " + e2.getKey().name() + " = " + e2.getValue());
            }
        }
    }

    @Test
    public void dumpIntFgets42() throws IOException {
        // R102 regression check: int_fgets_divide_42 bad() is
        // expected to be reported. The 42-family body
        //   int data = -1;
        //   data = badSource(data);   // badSource sets data = atoi(inputBuffer) (Call)
        //   printIntLine(100 / data);
        // The Call result is UNKNOWN (Call is side-effect
        // by R91-1). The return value is the local data
        // (UNKNOWN). The caller's data_2 should be UNKNOWN
        // and the bad() div should fire.
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__int_fgets_divide_42.c");
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "int_42.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.divideByZeroOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== int 42 findings ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
        CrossFunctionConstantPropagation.resetForTest();
        var result = CrossFunctionConstantPropagation.ensurePrescanned(store);
        System.out.println("=== int 42 cross view ===");
        for (var e : result.entrySet()) {
            System.out.println("FN: " + e.getKey().name());
            for (var e2 : e.getValue().entrySet()) {
                System.out.println("  " + e2.getKey().name() + " = " + e2.getValue());
            }
        }
    }

    @Test
    public void dumpIntFscanf12() throws IOException {
        // R102 regression check: int_fscanf_divide_12 bad() is
        // expected to be reported. The 12-family body
        //   int data = -1;
        //   if (globalReturnsTrueOrFalse()) {
        //       fscanf(stdin, "%d", &data);
        //   } else {
        //       data = 7;
        //   }
        //   if (globalReturnsTrueOrFalse()) {
        //       printIntLine(100 / data);
        //   }
        // The R93 demote should make data ever-UNKNOWN
        // (fscanf with &data). The bad() div should
        // fire (TP).
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__int_fscanf_divide_12.c");
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "int_fscanf_12.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.divideByZeroOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== int_fscanf_12 findings ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
        // Show IR for bad.
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            System.out.println("=== " + fn.name() + " IR ===");
            for (var blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
        // Show R91-1 for bad.
        System.out.println("=== int_fscanf_12 R91-1 for bad ===");
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            java.util.Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                    ConstantPropagation.analyze(fn);
            for (var e : env.entrySet()) {
                System.out.println("  " + e.getKey().name() + " = " + e.getValue());
            }
        }
    }

    @Test
    public void dumpIntFscanf42() throws IOException {
        // R102 regression: int_fscanf_divide_42 bad() is
        // expected to be reported. The 42-family body
        //   int data = -1;
        //   data = badSource(data);
        //   printIntLine(100 / data);
        // badSource has fscanf(stdin, "%d", &data)
        // which makes data ever-UNKNOWN in R93.2. The
        // return value of badSource is data (UNKNOWN).
        // The cross function propagation should give
        // the caller's data_2 = UNKNOWN, and the bad()
        // div should fire.
        Path file = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__int_fscanf_divide_42.c");
        String src = Files.readString(file);
        String snippet = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "int_fscanf_42.c");
        // Show IR for bad function.
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad") || fn.name().contains("good")) continue;
            System.out.println("=== " + fn.name() + " IR ===");
            for (var blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
        // Show IR for badSource.
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().equals("badSource")) continue;
            System.out.println("=== " + fn.name() + " IR ===");
            for (var blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.divideByZeroOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== int_fscanf_42 findings ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
    }

    @Test
    public void dumpGoodG2BIR() throws IOException {
        Path fileA = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_22a.c");
        Path fileB = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_22b.c");
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (Path f : new Path[]{fileA, fileB}) {
            String src = Files.readString(f);
            String snippet = JulietSupport.withHeader(src, f.getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
            store.register(prog, f.getFileName().toString());
            for (TacFunction fn : prog.functions()) {
                if (fn.name().contains("goodG2B")) {
                    System.out.println("=== " + fn.name() + " (a.c) ===");
                    for (var blk : fn.blocks()) {
                        System.out.println("BLOCK " + blk.label());
                        for (TacInstruction ins : blk.instructions()) {
                            System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                        }
                    }
                }
            }
        }
    }

    @Test
    public void dumpGoodG2BFindings() throws IOException {
        Path fileA = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_22a.c");
        Path fileB = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_22b.c");
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (Path f : new Path[]{fileA, fileB}) {
            String src = Files.readString(f);
            String snippet = JulietSupport.withHeader(src, f.getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
            store.register(prog, f.getFileName().toString());
        }
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.divideByZeroOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings ===");
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
        // Also dump what the DBZ checker sees for
        // the cross function r91 view.
        System.out.println("=== r92Global pre-scan ===");
        // Use the ensurePrescanned to force the run.
        CrossFunctionConstantPropagation.resetForTest();
        var result = CrossFunctionConstantPropagation.ensurePrescanned(store);
        System.out.println("=== After reset+prescan ===");
        for (var e : result.entrySet()) {
            System.out.println("  FN: " + e.getKey().name());
            for (var e2 : e.getValue().entrySet()) {
                System.out.println("    " + e2.getKey().name() + " = " + e2.getValue());
            }
        }
    }

    @Test
    public void dumpR91Values() throws IOException {
        // Dump what R91-1 sees for data in goodG2B.
        Path fileA = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE369_Divide_by_Zero", "s01",
                "CWE369_Divide_by_Zero__float_fgets_22a.c");
        String src = Files.readString(fileA);
        String snippet = JulietSupport.withHeader(src, fileA.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodG2B")) continue;
            java.util.Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                    ConstantPropagation.analyze(fn);
            System.out.println("=== " + fn.name() + " R91-1 ===");
            for (var e : env.entrySet()) {
                System.out.println("  " + e.getKey().name() + " = " + e.getValue());
            }
        }
    }
}
