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
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R151 step 3: end-to-end test for the virtual-dispatch
 * fallback exposure. Loads the CWE-78 flow-variant 81 file
 * trio (81a.cpp + 81_bad.cpp + 81_goodG2B.cpp) and confirms
 * the cross-function chain {@code bad -> action -> execlp}
 * emits a taint finding for the {@code bad()} function.
 *
 * <p>Without R151 step 3, the {@code action} function's
 * body hardcodes its {@code EXECLP} args as {@code COMMAND_INT}
 * literals — the strict-DFA trace says "the {@code data}
 * parameter is unused inside action", so the R5 cross-function
 * exposure map stays empty and the cross-TU chain silently
 * dies. The fallback exposure (registered when a function
 * contains a sink call but no argument strictly traces to a
 * parameter) flips the case: the postPass sees
 * {@code exposureByName["action"]} and the deferred candidate
 * {@code bad -> action(data)} resolves to a finding.</p>
 *
 * <p>This is the unit-level end-to-end check for the R149
 * diagnostic's FN pattern (Cwe78 w32 _81+ split-flow
 * variants). The Juliet per-file metric driver validates
 * the swing on the full corpus.</p>
 */
public class R151Cwe78ClassHierarchyTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    @Test
    public void badActionExeclpCrossFileChainEmitsFinding() throws IOException {
        // Load the three files: 81a.cpp (the entry / bad()
        // function), 81_bad.cpp (the action() body in the bad
        // class), 81_goodG2B.cpp (the action() body in the
        // goodG2B class). The Juliet test runner groups these
        // three by family stem "_81" and runs them as one
        // engine run; we mimic that.
        Path[] paths = new Path[] {
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_connect_socket_execlp_81a.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_connect_socket_execlp_81_bad.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_connect_socket_execlp_81_goodG2B.cpp"),
        };
        for (Path p : paths) {
            Assumptions.assumeTrue(Files.isRegularFile(p),
                    "missing: " + p);
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        // R151 step 3: enable R88A-1 mode for C++ member
        // calls so the call graph edges link `bad()` to
        // `action` (the virtual method name) instead of
        // `field_1` (the R86 placeholder). Without this,
        // the R5 cross-function chain breaks at the C++
        // virtual dispatch boundary.
        TacBuilder.setPreserveMemberCallNameForTU(null);
        try {
            for (int i = 0; i < paths.length; i++) {
                String code = Files.readString(paths[i]);
                String snippet = JulietSupport.withHeader(
                        code, paths[i].getFileName().toString());
                TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
                store.register(prog, paths[i].getFileName().toString());
            }
        } finally {
            TacBuilder.setPreserveMemberCallNameForTU(null);
        }

        // Run the engine with the taint-only registry.
        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();

        // The cross-TU chain `bad -> action -> execlp` should
        // emit a taint-flow finding for the bad() function.
        // R151 step 3's fallback exposure is what closes the
        // loop (the action() body's execlp call uses hardcoded
        // COMMAND_INT literals, not the data parameter, so
        // strict DFA says "data doesn't flow to execlp").
        int nBadFindings = 0;
        for (Finding f : reporter.findings()) {
            if (f.function() != null && f.function().name().equals("bad")) {
                nBadFindings++;
            }
        }
        if (nBadFindings == 0) {
            // Diagnostic dump: list every finding so the
            // failure message tells us which cross-function
            // chain broke.
            System.out.println("---- findings emitted ----");
            for (Finding f : reporter.findings()) {
                System.out.println("  " + (f.function() != null
                        ? f.function().name() : "?") + ": " + f.message());
            }
            // Also dump the post-init R5 exposure summary
            // (the postPass clears it after emitting findings,
            // so we have to capture this snapshot indirectly
            // via the R5 post-init check; for the failure
            // case the map is empty by the time we read it,
            // so just report the count).
            System.out.println("---- exposureByName at test time (likely empty post-postPass) ----");
            try {
                Field f = io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker.class
                        .getDeclaredField("exposureByName");
                f.setAccessible(true);
                @SuppressWarnings("unchecked")
                Map<String, ?> exposure = (Map<String, ?>) f.get(null);
                System.out.println("  size=" + exposure.size());
            } catch (Throwable t) {
                System.out.println("  (reflect failed: " + t + ")");
            }
        }
        if (nBadFindings < 1) {
            throw new AssertionError("expected at least 1 finding on bad() "
                    + "from the cross-TU bad -> action -> execlp chain, "
                    + "got " + nBadFindings
                    + " (R151 step 3 fallback exposure did not fire)");
        }
    }
}
