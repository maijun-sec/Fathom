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
package org.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.fathom.dfa.checkers.taint.TaintChecker;
import org.fathom.dfa.minicases.MiniCase;
import org.fathom.dfa.minicases.MiniCases;
import org.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R416: the SINK is behind a FILE-SCOPE function pointer.
 *
 * <p>A file-scope function pointer holds its target in the program's
 * global table - the initializer is a constant value - and not in an
 * instruction.  The reader of the program's function-pointer targets walked
 * the instructions of the functions only, so the binding was invisible and a
 * call through such a pointer reached no sink.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R416FileScopeFunctionPointerSinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r416_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a file-scope function pointer is reported")
    void theSinkBehindAFileScopeFunctionPointerIsReported() {
        MiniCase c = MiniCase.builder("r416-funcptr-addr-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r416_apply")
                .file("r416filescope.c", PREAMBLE
                        + "cmd_fn r416_fp = &system;\n"
                        + "void r416_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r416_fp(buf);\n"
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
        MiniCase c = MiniCase.builder("r416-funcptr-addr-file-scope-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r416filescopequiet.c", PREAMBLE
                        + SAFE_TARGET
                        + "cmd_fn r416_fp = &r416_safe;\n"
                        + "void r416_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r416_fp(buf);\n"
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
        MiniCase c = MiniCase.builder("r416-funcptr-addr-local-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r416_apply")
                .file("r416local.c", PREAMBLE
                        + "void r416_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = &system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the local binding was already covered and has to keep "
                        + "working, got: " + findings);
    }

    /**
     * The DIRECT declarator form of the same declaration stays silent - on
     * purpose, and this test pins it.
     *
     * <p>That form is a different mechanism: the front end registers the
     * global but records no initializer for it (there is no enclosing
     * function to hold one), so the binding is not in the program yet.
     * That is a gap of its own - the front end would have to record the
     * initializer of a file-scope function pointer - and it is left open
     * on purpose.</p>
     */
    @Test
    @DisplayName("the direct declarator at file scope stays silent - no initializer yet")
    void theDirectDeclaratorAtFileScopeStaysSilentNoInitializerYet() {
        MiniCase c = MiniCase.builder("r416-funcptr-direct-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r416direct.c", PREAMBLE
                        + "int (*r416_fp)(const char *) = &system;\n"
                        + "void r416_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r416_fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the front end records no initializer for a file-scope "
                        + "function pointer of the direct declarator form, so "
                        + "the binding is not in the program yet - this gap "
                        + "is left open on purpose, got: " + findings);
    }
}
