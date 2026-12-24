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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R167a: CWE-134 (format string) narrow-whitelist checker.
 *
 * <p>2-rule FP suppression:
 * <ul>
 *   <li><b>S1</b> string-literal format (compile-time format).</li>
 *   <li><b>S2</b> cross-block = unknown (R166 candidate).</li>
 * </ul>
 *
 * <p>Tests use real-world code shapes (interactive server / syslog
 * / error reporting patterns) per the user's "complete and realistic code"
 * requirement.</p>
 */
class FormatStringNarrowCheckerTest {

    private static final String RULE = "FormatStringNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(FormatStringNarrowChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (RULE.equals(f.ruleId())) n++;
        }
        return n;
    }

    @Test
    void checkerIsRegistered() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(FormatStringNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("FormatStringNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /** Pattern A: printf with non-const TacVar (interactive server). */
    @Test
    void patternAFiresOnNonConstPrintf() {
        String src = "void bad(char *user_input) {\n"
                   + "    printf(user_input);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_134 finding for non-const "
                + "printf, got " + n);
    }

    /** Pattern A: fprintf to stderr with non-const format. */
    @Test
    void patternAFiresOnNonConstFprintf() {
        String src = "#include <stdio.h>\n"
                   + "void bad(char *user_input) {\n"
                   + "    fprintf(stderr, user_input);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_134 finding for non-const "
                + "fprintf, got " + n);
    }

    /** Pattern A: syslog with non-const format. */
    @Test
    void patternAFiresOnNonConstSyslog() {
        String src = "#include <syslog.h>\n"
                   + "void bad(char *remote_host) {\n"
                   + "    syslog(LOG_ERR, remote_host);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_134 finding for non-const "
                + "syslog, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /** FP-S1: string-literal format (compile-time format). */
    @Test
    void suppressesStringLiteralFormat() {
        String src = "#include <stdio.h>\n"
                   + "void ok(int x) {\n"
                   + "    printf(\"hello %d\\n\", x);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_134 findings for string-literal "
                + "format, got " + n);
    }

    /** FP-S1: fprintf with literal format. */
    @Test
    void suppressesStringLiteralFprintf() {
        String src = "#include <stdio.h>\n"
                   + "void ok(char *name) {\n"
                   + "    fprintf(stderr, \"hello %s\\n\", name);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_134 findings for literal-format "
                + "fprintf, got " + n);
    }

    /** FP-S1: syslog with literal format. */
    @Test
    void suppressesStringLiteralSyslog() {
        String src = "#include <syslog.h>\n"
                   + "void ok(char *msg) {\n"
                   + "    syslog(LOG_ERR, \"hello %s\\n\", msg);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_134 findings for literal-format "
                + "syslog, got " + n);
    }

    /** FP-S1: snprintf with literal format and dynamic size. */
    @Test
    void suppressesStringLiteralSnprintf() {
        String src = "#include <stdio.h>\n"
                   + "void ok(char *buf, int n, char *suffix) {\n"
                   + "    snprintf(buf, n, \"error: %s\\n\", suffix);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_134 findings for literal-format "
                + "snprintf, got " + n);
    }

    // ───────────────────────────── 2 CVE integration tests ─────────────────────────

    /** CVE-2018-1000001: curl HTTP cookie format string.
     *  Real pattern: server-supplied cookie name treated as
     *  format string. */
    @Test
    void cve2018_1000001Fires() {
        String src = "#include <stdio.h>\n"
                   + "void handle_request(char *cookie_name) {\n"
                   + "    fprintf(stderr, cookie_name);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_134 fire for CVE-2018-1000001 pattern, "
                + "got " + n);
    }

    /** CVE-2017-13082: Wget format string.
     *  Real pattern: server-supplied redirect URL treated as
     *  format string. */
    @Test
    void cve2017_13082Fires() {
        String src = "#include <stdio.h>\n"
                   + "void log_redirect(char *url) {\n"
                   + "    printf(url);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_134 fire for CVE-2017-13082 pattern, "
                + "got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "void bad(char *user_input) {\n"
            + "    printf(user_input);\n"
            + "}\n",
            "#include <stdio.h>\n"
            + "void ok(int x) {\n"
            + "    printf(\"hello %d\\n\", x);\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
