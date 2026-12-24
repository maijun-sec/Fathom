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

import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R417: the SINK is behind a FILE-SCOPE function pointer of the DIRECT
 * declarator form.
 *
 * <p>The front end registers that global but emits no value for it: there
 * is no function body to hold an assignment, so the binding the pointer
 * holds was not in the program, and a call through the pointer reached no
 * sink.  The global's own record now carries the initializer - the
 * address of the function - which is the shape the typedef form already
 * used.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R417DirectDeclaratorFileScopeSinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r417_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a file-scope direct declarator is reported")
    void theSinkBehindAFileScopeDirectDeclaratorIsReported() {
        MiniCase c = MiniCase.builder("r417-funcptr-addr-direct-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r417_apply")
                .file("r417direct.c", PREAMBLE
                        + "int (*r417_fp)(const char *) = &system;\n"
                        + "void r417_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r417_fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the file-scope pointer holds the address of a sink and the "
                        + "tainted buffer reaches it, got: " + findings);
    }

    @Test
    @DisplayName("the address of a target that is not a sink stays quiet")
    void theAddressOfATargetThatIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r417-funcptr-addr-direct-file-scope-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r417directquiet.c", PREAMBLE
                        + SAFE_TARGET
                        + "int (*r417_fp)(const char *) = &r417_safe;\n"
                        + "void r417_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r417_fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the address names a function that is not a sink, got: "
                        + findings);
    }

    @Test
    @DisplayName("the local binding is still reported")
    void theLocalBindingIsStillReported() {
        MiniCase c = MiniCase.builder("r417-funcptr-addr-local-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r417_apply")
                .file("r417local.c", PREAMBLE
                        + "void r417_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*fp)(const char *) = &system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the local binding was already covered and has to keep "
                        + "working, got: " + findings);
    }

    @Test
    @DisplayName("the typedef form at file scope is still reported")
    void theTypedefFormAtFileScopeIsStillReported() {
        MiniCase c = MiniCase.builder("r417-funcptr-addr-typedef-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r417_apply")
                .file("r417typedef.c", PREAMBLE
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r417_fp = &system;\n"
                        + "void r417_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r417_fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the typedef form was already covered and has to keep "
                        + "working, got: " + findings);
    }
}
