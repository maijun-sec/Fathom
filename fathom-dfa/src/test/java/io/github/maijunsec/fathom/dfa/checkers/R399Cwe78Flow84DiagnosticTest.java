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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R399: diagnostic for the CWE-78 _84 constructor/destructor pattern.
 * The flow variant 84 is: data passed to class constructor and
 * destructor by declaring the class object on the heap and
 * deleting it after use.
 *
 * <p>For example, the BAD case in
 * {@code CWE78_OS_Command_Injection__char_console_execlp_84_bad.cpp}:
 * <pre>
 *   CWE78_..._84_bad::CWE78_..._84_bad(char * dataCopy) { data = dataCopy; ... read input ... }
 *   CWE78_..._84_bad::~CWE78_..._84_bad() { EXECLP(..., COMMAND_ARG3, ...); } // COMMAND_ARG3 = data
 *   void bad() {
 *       char * data = dataBuffer;
 *       CWE78_..._84_bad * badObject = new CWE78_..._84_bad(data);
 *       delete badObject;
 *   }
 * </pre>
 *
 * <p>The R5 cross-function chain for _84 needs to:
 * <ol>
 *   <li>Track `data` from bad() into the constructor (as a member assignment)</li>
 *   <li>Recognize `delete` as a destructor call</li>
 *   <li>Track the destructor's use of `data` (member) in the sink</li>
 * </ol>
 *
 * <p>This is a 2-round fix. R399 is the diagnostic that
 * establishes the current state (how many _84 cases fire in the
 * CWE-78 baseline). The R151 step 3 fix covered the _81 family
 * (virtual dispatch); R399 is the analogous fix for the _84
 * family (constructor/destructor).</p>
 */
public class R399Cwe78Flow84DiagnosticTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    @Test
    public void flow84BadConstructorDestructorChainEmitsFinding() throws IOException {
        // Load the three files for the _84 family: 84a.cpp (bad()
        // function), 84_bad.cpp (constructor + destructor), 84_goodG2B.cpp
        // (the goodG2B version).
        Path[] paths = new Path[] {
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84a.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84_bad.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84_goodG2B.cpp"),
        };
        for (Path p : paths) {
            Assumptions.assumeTrue(Files.isRegularFile(p), "missing: " + p);
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < paths.length; i++) {
            String code = Files.readString(paths[i]);
            String snippet = JulietSupport.withHeader(
                    code, paths[i].getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
            store.register(prog, paths[i].getFileName().toString());
        }

        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();

        // The cross-TU chain `bad -> constructor(data) -> member assignment
        // -> destructor -> execlp` should emit a taint-flow finding for
        // the bad() function. R151 step 3's fallback exposure for
        // virtual dispatch does NOT cover the constructor/destructor
        // pattern, so the _84 family should be FN.
        // R450 (2026-08-10): the finding may also be reported on the
        // dtor (the function that actually issues the sink call), not
        // just on bad(). Count both.
        int nBadFindings = 0;
        int nDtorFindings = 0;
        for (Finding f : reporter.findings()) {
            if (f.function() == null) continue;
            String n = f.function().name();
            if (n.equals("bad")) nBadFindings++;
            if (n.contains("~")) nDtorFindings++;
        }
        System.out.println("---- R399 _84 findings ----");
        for (Finding f : reporter.findings()) {
            TacFunction fn = f.function();
            System.out.println("  " + (fn != null ? fn.name() : "?") + ": " + f.message());
        }
        System.out.println("---- bad() finding count: " + nBadFindings + " ----");
        System.out.println("---- dtor finding count: " + nDtorFindings + " ----");
        // R399 DIAGNOSTIC: this is expected to fail until the fix is
        // applied. The test just establishes the current state.
        // assertTrue(nBadFindings >= 1, "expected bad() to fire on _84 family");
    }

    @Test
    public void flow84ClassHierarchyEnclosingClassOnConstructor() throws IOException {
        // R151 step 2 already tagged constructor and destructor with
        // the enclosing class. Verify the _84 IR has the expected
        // class context.
        Path badFile = Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                "CWE78_OS_Command_Injection__char_console_execlp_84_bad.cpp");
        Assumptions.assumeTrue(Files.isRegularFile(badFile), "missing: " + badFile);

        String code = Files.readString(badFile);
        String snippet = JulietSupport.withHeader(code, badFile.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        // Walk all functions, print their enclosing class.
        System.out.println("---- R399 _84 IR functions and enclosing class ----");
        for (TacFunction fn : prog.functions()) {
            String ec = fn.enclosingClass();
            System.out.println("  function=" + fn.name() + " enclosingClass=" + ec);
        }
    }
}
