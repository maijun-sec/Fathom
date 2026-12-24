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
 * R418: the SINK is behind the COPY of a function pointer.
 *
 * <p>A pointer may hold the value of ANOTHER pointer -
 * {@code cmd_fn b = a;} - and that is not one of the shapes the reader
 * of the program's function-pointer targets knew: a string constant, the
 * address of a function, and a variable that names a function.  The copy
 * was therefore not a binding, and a call through the copy reached no
 * sink.</p>
 *
 * <p>The three cases below are the three places a copy can sit: a local
 * that copies a local, a local that copies a file-scope pointer, and a
 * file-scope pointer that is copied inside a function.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R418FunctionPointerCopySinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r418_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a copy of a local pointer is reported")
    void theSinkBehindACopyOfALocalPointerIsReported() {
        MiniCase c = MiniCase.builder("r418-funcptr-copy-local",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r418_apply")
                .file("r418copylocal.c", PREAMBLE
                        + "void r418_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*a)(const char *) = &system;\n"
                        + "  int (*b)(const char *) = a;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy holds what the source holds, so the tainted "
                        + "buffer reaches the sink behind it, got: " + findings);
    }

    @Test
    @DisplayName("the sink behind a copy of a file-scope pointer is reported")
    void theSinkBehindACopyOfAFileScopePointerIsReported() {
        // The copy is written in the TYPEDEF form: the direct declarator
        // form of a copy of a file-scope pointer is a different mechanism
        // - the front end writes the name down as a string constant
        // instead of naming the variable - and that gap is R419's.
        MiniCase c = MiniCase.builder("r418-funcptr-copy-of-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r418_apply")
                .file("r418copyoffile.c", PREAMBLE
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r418_g = &system;\n"
                        + "void r418_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn b = r418_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the local copy holds what the file-scope pointer holds, so "
                        + "the tainted buffer reaches the sink behind it, got: "
                        + findings);
    }

    @Test
    @DisplayName("the sink behind a file-scope pointer copied in a function is reported")
    void theSinkBehindAFileScopePointerCopiedInAFunctionIsReported() {
        MiniCase c = MiniCase.builder("r418-funcptr-copy-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r418_apply")
                .file("r418copyfile.c", PREAMBLE
                        + "int (*r418_g)(const char *) = &system;\n"
                        + "int (*r418_h)(const char *);\n"
                        + "void r418_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  r418_h = r418_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  r418_h(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the file-scope pointer is one object of the whole program, "
                        + "so the copy reaches the sink behind the pointer it "
                        + "copies, got: " + findings);
    }

    @Test
    @DisplayName("the sink behind a chain of file-scope copies is reported")
    void theSinkBehindAChainOfFileScopeCopiesIsReported() {
        // The chain has to be followed to the END: the first pointer is
        // copied from the second, and the second from the one that holds
        // the sink - one hop is not enough.
        MiniCase c = MiniCase.builder("r418-funcptr-copy-chain",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r418_apply")
                .file("r418chain.c", PREAMBLE
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r418_g = &system;\n"
                        + "cmd_fn r418_a;\n"
                        + "cmd_fn r418_b;\n"
                        + "void r418_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  r418_a = r418_b;\n"
                        + "  r418_b = r418_g;\n"
                        + "  read(0, buf, 64);\n"
                        + "  r418_a(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the chain of copies is followed to the end, so the tainted "
                        + "buffer reaches the sink behind it, got: " + findings);
    }

    @Test
    @DisplayName("a copy of a target that is not a sink stays quiet")
    void aCopyOfATargetThatIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r418-funcptr-copy-local-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r418copylocalquiet.c", PREAMBLE
                        + SAFE_TARGET
                        + "void r418_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  int (*a)(const char *) = &r418_safe;\n"
                        + "  int (*b)(const char *) = a;\n"
                        + "  read(0, buf, 64);\n"
                        + "  b(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy holds the address of a function that is not a "
                        + "sink, got: " + findings);
    }
}
