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
package io.github.maijunsec.fathom.dfa.checkers.platform;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R137: SignalHandlerErrnoChecker unit tests. Locks in the
 * save-errno invariant for signal handlers:
 * <ol>
 *   <li>handler that does NOT save errno before a libcall —
 *       flagged as MISSING_RESTORE (CWE-696).</li>
 *   <li>handler that DOES save errno — no finding.</li>
 *   <li>non-handler function (not registered via signal /
 *       sigaction) — no finding even if it touches errno.</li>
 * </ol>
 */
public class SignalHandlerErrnoCheckerTest {

    private static List<Finding> run(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(SignalHandlerErrnoChecker.class),
                reporter);
        engine.run();
        return reporter.findings();
    }

    @Test
    void handlerWithoutErrnoSaveIsFlagged() {
        // handler() is registered as the SIGINT handler
        // but never reads or stores errno. CWE-696.
        String src = ""
                + "typedef void (*sighandler_t)(int);\n"
                + "sighandler_t signal(int sig, sighandler_t fn);\n"
                + "int printf(const char* fmt, ...);\n"
                + "void handler(int sig) {\n"
                + "    printf(\"got signal %d\\n\", sig);\n"
                + "}\n"
                + "void registerIt(void) {\n"
                + "    signal(2, handler);\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(1, findings.size(),
                "expected 1 finding (MISSING_RESTORE); got " + findings);
        Finding f = findings.get(0);
        assertTrue(f.message().contains("MISSING_RESTORE"),
                "expected MISSING_RESTORE message; got: " + f);
    }

    @Test
    void handlerWithErrnoSaveIsClean() {
        // handler() saves errno before the libcall and
        // restores it on return. CWE-696 clean.
        String src = ""
                + "typedef void (*sighandler_t)(int);\n"
                + "sighandler_t signal(int sig, sighandler_t fn);\n"
                + "int printf(const char* fmt, ...);\n"
                + "void handler(int sig) {\n"
                + "    int saved_errno = errno;\n"
                + "    printf(\"got signal %d\\n\", sig);\n"
                + "    errno = saved_errno;\n"
                + "}\n"
                + "void registerIt(void) {\n"
                + "    signal(2, handler);\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(0, findings.size(),
                "expected no findings (handler saves errno); got: " + findings);
    }

    @Test
    void nonHandlerIsNotFlagged() {
        // plainFn() is not registered as a signal handler
        // and references errno, but should NOT be
        // flagged (it's not a handler).
        String src = ""
                + "void plainFn(void) {\n"
                + "    int x = errno;\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(0, findings.size(),
                "expected no findings (not a signal handler); got: " + findings);
    }
}
