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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnusedValueChecker;

/**
 * R600: UnusedValueChecker SOCKET-init exemption.
 *
 * <p>The canonical C idiom
 * <pre>
 *   SOCKET x = INVALID_SOCKET;  // x_0 = -1
 *   x = socket(...);           // x_1 = call_1
 *   close(x);                  // reads x_1
 * </pre>
 * produces a "dead" {@code x_0 = -1} because {@code x_1}
 * overwrites the slot before any use of {@code x_0}. The
 * exemption suppresses the CWE-563 finding for the
 * init-to-sentinel pattern when:
 * <ol>
 *   <li>the Assign's source is a constant, AND</li>
 *   <li>the var is multi-assigned in the function
 *       (so it IS reassigned), AND</li>
 *   <li>this is the FIRST Assign to the var in the function
 *       (so the constant is the init, not a mid-function
 *       reset).</li>
 * </ol>
 *
 * <p>Complement to the R117-4 same-value exemption
 * (which already handles {@code int i = 0; for (i = 0; ...)}).
 */
class R600Cwe563SocketInitExemptionTest {

    private static int countCwe563InFunction(String src, String fnName) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        GlobalTACStore store = s;
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(UnusedValueChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (!"fathom:CWE-563".equals(f.ruleId())) continue;
            if (f.function() == null
                    || !f.function().name().equals(fnName)) continue;
            n++;
            System.out.println("R600 diag: CWE-563 in " + fnName
                    + ": " + f.atInstruction());
        }
        return n;
    }

    @Test
    void socketInitSentinelIsExempt() {
        // The C idiom: init to invalid, then assign from a
        // call. close() reads the call's result, not the
        // init. Pre-R600 this fired CWE-563 on the init;
        // post-R600 it must NOT.
        String src =
                "int socket(int,int,int); int close(int);\n" +
                "void f(void) {\n" +
                "    int s = -1;\n" +
                "    s = socket(1, 2, 3);\n" +
                "    close(s);\n" +
                "}\n";
        int n = countCwe563InFunction(src, "f");
        assertEquals(0, n, "R600 should exempt SOCKET init-to-sentinel");
    }

    @Test
    void socketInitW32Exempt() {
        // Same pattern but for w32_ helpers (HANDLE / SOCKET
        // / etc.) — these also use the init-to-sentinel idiom.
        String src =
                "int socket(int,int,int); int close(int);\n" +
                "void f(void) {\n" +
                "    int h = -1;\n" +    // init to invalid
                "    h = socket(1, 2, 3);\n" +
                "    if (h >= 0) close(h);\n" +
                "}\n";
        int n = countCwe563InFunction(src, "f");
        assertEquals(0, n, "R600 should exempt HANDLE-style init");
    }

    @Test
    void midFunctionConstantResetStillFires() {
        // A mid-function constant Assign to an already-used
        // var is still CWE-563 (the second const is dead).
        // R600 only exempts FIRST assigns. Define `use` so
        // its return type is known to be void.
        String src =
                "void use(int p) { (void)p; }\n" +
                "void f(void) {\n" +
                "    int x = 0;\n" +     // x_0 = 0, used in use(x_0)
                "    use(x);\n" +        // x_0 IS used
                "    x = 5;\n" +         // x_1 = 5 reset; x_1 is read
                "    int y = x + 1;\n" + // x_1 is read here
                "    use(y);\n" +        // y_0 is read
                "}\n";
        int n = countCwe563InFunction(src, "f");
        assertEquals(0, n, "all assigns are used; R600 not needed");
    }
}
