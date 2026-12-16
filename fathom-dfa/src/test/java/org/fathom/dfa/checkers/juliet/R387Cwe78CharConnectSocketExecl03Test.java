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
package org.fathom.dfa.checkers.juliet;

import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.fathom.dfa.store.GlobalTACStore;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import org.fathom.dfa.analyze.SinkFamilyRegistry;

/**
 * R387 v2: CWE-78 char_connect_socket_execl_03 case is FN.
 * Diagnostic: run AnalysisEngine against just the bad() and see whether
 * recv → data → EXECL fires, and dump the bad() TAC.
 */
class R387Cwe78CharConnectSocketExecl03Test {

    private static final Path JULIET_ROOT = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE78_OS_Command_Injection", "s01");

    @Test
    void checkSourcesAndSinks() {
        var sources = org.fathom.dfa.analyze.SinkFamilyRegistry.defaults()
                .family("taint.sources");
        var sinks = org.fathom.dfa.analyze.SinkFamilyRegistry.defaults()
                .family("taint.sinks");
        System.out.println("==== taint sources / sinks ====");
        System.out.println("recv in taint.sources: " + sources.contains("recv"));
        System.out.println("execl in taint.sinks: " + sinks.contains("execl"));
        System.out.println("_execl in taint.sinks: " + sinks.contains("_execl"));
    }

    @Test
    void dumpBadTac() throws IOException {
        Path file = JULIET_ROOT.resolve(
                "CWE78_OS_Command_Injection__char_connect_socket_execl_03.c");
        assumeTrue(Files.isRegularFile(file), "Juliet fixture missing: " + file);
        String src = Files.readString(file);
        var prog = new TacBuilder().build(TacDemo.parse(src));
        System.out.println("==== char_connect_socket_execl_03 BAD TAC ====");
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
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
    void runBadOnly() throws IOException {
        Path file = JULIET_ROOT.resolve(
                "CWE78_OS_Command_Injection__char_connect_socket_execl_03.c");
        assumeTrue(Files.isRegularFile(file), "Juliet fixture missing: " + file);
        String src = Files.readString(file);
        var prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "char_connect_socket_execl_03.c");
        CheckerRegistry r = DefaultCheckerRegistry.taintOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, r, reporter);
        engine.run();
        System.out.println("==== char_connect_socket_execl_03 BAD: AnalysisEngine findings ====");
        int idx = 0;
        for (Finding f : reporter.findings()) {
            System.out.println("  [" + (idx++) + "] " + f);
        }
        System.out.println("Total: " + reporter.size());
    }
}
