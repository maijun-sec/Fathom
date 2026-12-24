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
 * R419: the COPY of a file-scope pointer, written in the DIRECT declarator
 * form.
 *
 * <p>The front end cannot read the variable out of a function-typed
 * declarator, so the initializer used to be written down as a string
 * constant holding the NAME of whatever the declaration names - and the
 * reader of a binding value cannot tell that name from the name of a
 * function.  A copy of a file-scope pointer was therefore invisible: the
 * reader saw a pointer that holds a function called "g", and there is no
 * such function.</p>
 *
 * <p>The front end now resolves the file-scope variable, so the copy is a
 * variable reference again - the shape the typedef form has - and the
 * reader of R418 follows it to the sink.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R419FunctionPointerCopySpellingTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r419_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a copy in the direct declarator form is reported")
    void theSinkBehindACopyInTheDirectDeclaratorFormIsReported() {
        MiniCase c = MiniCase.builder("r419-funcptr-copy-direct-declarator",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r419_apply")
                .file("r419directcopy.c", PREAMBLE
                        + "int (*r419_g)(const char *) = &system;\n"
                        + "void r419_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*b)(const char *) = r419_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy holds what the file-scope pointer holds, so the "
                        + "tainted buffer reaches the sink behind it, got: "
                        + findings);
    }

    @Test
    @DisplayName("the address of a target that is not a sink stays quiet")
    void theAddressOfATargetThatIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r419-funcptr-copy-direct-declarator-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r419directcopyquiet.c", PREAMBLE
                        + SAFE_TARGET
                        + "int (*r419_g)(const char *) = &r419_safe;\n"
                        + "void r419_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*b)(const char *) = r419_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy holds the address of a function that is not a "
                        + "sink, got: " + findings);
    }

    @Test
    @DisplayName("the typedef form of the copy is still reported")
    void theTypedefFormOfTheCopyIsStillReported() {
        MiniCase c = MiniCase.builder("r419-funcptr-copy-typedef-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r419_apply")
                .file("r419typedefcopy.c", PREAMBLE
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r419_g = &system;\n"
                        + "void r419_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn b = r419_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the typedef form was already covered and has to keep "
                        + "working, got: " + findings);
    }

    @Test
    @DisplayName("the copy of a function still reaches the sink")
    void theCopyOfAFunctionStillReachesTheSink() {
        MiniCase c = MiniCase.builder("r419-funcptr-copy-of-function",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r419_apply")
                .file("r419copyoffunction.c", PREAMBLE
                        + "void r419_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*b)(const char *) = system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy of a FUNCTION holds that function, and the shape "
                        + "must not change, got: " + findings);
    }
}
