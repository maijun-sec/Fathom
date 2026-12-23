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
 * R415: the SINK is behind a DIRECT pointer declarator that holds the
 * address of the sink.
 *
 * <p>The recovery of a pointer-to-function declaration reads the name and
 * the initializer out of the raw signature, because the typed AST does
 * not expose them.  It accepted a plain identifier only, so
 * {@code int (*fp)(const char *) = &amp;system;} did not match, the
 * declaration was dropped, and the pointer had no binding at all - while
 * the typedef form ({@code cmd_fn fn = &amp;system;}, which R414
 * covered) had one.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R415FunctionPointerDirectAddressSinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r415_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a direct declarator that holds an address is reported")
    void theSinkBehindADirectDeclaratorThatHoldsAnAddressIsReported() {
        MiniCase c = MiniCase.builder("r415-funcptr-addr-direct-local",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r415_apply")
                .file("r415local.c", PREAMBLE
                        + "void r415_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*fp)(const char *) = &system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer holds the address of a sink and the tainted "
                        + "buffer reaches it, got: " + findings);
    }

    @Test
    @DisplayName("the address of a target that is not a sink stays quiet")
    void theAddressOfATargetThatIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r415-funcptr-addr-direct-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r415safe.c", PREAMBLE
                        + SAFE_TARGET
                        + "void r415_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*fp)(const char *) = &r415_safe;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the address names a function that is not a sink, got: "
                        + findings);
    }

    @Test
    @DisplayName("the same declarator without the address is still reported")
    void theSameDeclaratorWithoutTheAddressIsStillReported() {
        MiniCase c = MiniCase.builder("r415-funcptr-plain-direct-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r415_apply")
                .file("r415plain.c", PREAMBLE
                        + "void r415_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*fp)(const char *) = system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the direct declarator without the address was already covered "
                        + "and has to keep working, got: " + findings);
    }

    /**
     * The file-scope shape of the same declarator stays silent - on
     * purpose, and this test pins it.
     *
     * <p>At file scope the declaration is registered as a global, but no
     * assignment is emitted for its initializer (there is no enclosing
     * function to hold one), so the binding the pointer holds is not in
     * the program yet.  That is a gap of its own - the front end would
     * have to record the initializer of a file-scope function pointer -
     * and it is left open on purpose.</p>
     */
    @Test
    @DisplayName("the file-scope shape stays silent - the initializer is deferred")
    void theFileScopeShapeStaysSilentTheInitializerIsDeferred() {
        MiniCase c = MiniCase.builder("r415-funcptr-addr-direct-global",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r415global.c", PREAMBLE
                        + "int (*fp)(const char *) = &system;\n"
                        + "void r415_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  fp(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the initializer of a file-scope function pointer is deferred, "
                        + "so the binding is not in the program yet - this gap "
                        + "is left open on purpose, got: " + findings);
    }
}
