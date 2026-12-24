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
import java.util.HashMap;
import java.util.Map;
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
 * R459-A1 (2026-08-11): profile a CWE-78 _84 cross-TU
 * goodG2B case to see which checkers over-fire. _84 has the
 * ctor/dtor pattern (R451/R452 fixed) but the cross-TU
 * pointer-to-data flow may still miss.
 */
public class Cwe78CrossTuProfileTest {
    @Test
    void profile84GoodG2B() throws Exception {
        // Find a _84 cross-TU test
        Path dir = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE78_OS_Command_Injection");
        // List dirs that have _84
        if (Files.isDirectory(dir)) {
            Files.list(dir).filter(p -> p.getFileName().toString().contains("s84")
                    || p.getFileName().toString().contains("s83")
                    || p.getFileName().toString().contains("s82")
                    || p.getFileName().toString().contains("s81"))
                .limit(3)
                .forEach(p -> System.out.println("s8x: " + p.getFileName()));
        }
    }
}
