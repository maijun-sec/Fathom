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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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

import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R423: the LENGTH of a COPY that a callee makes for its caller, on the
 * out-of-bounds side.
 *
 * <p>The cross-procedural buffer check works like this: the <b>callee</b>
 * says how many bytes it writes into each of its formal parameters, and the
 * <b>caller</b> compares that with the size of the buffer it passes.  The
 * callee could only say it for a copy whose size is an ARGUMENT -
 * {@code memcpy(dst, src, 20)}.  A copy of a STRING has no length
 * argument: the length is the length of the source, and the callee knows
 * its own source.  The callee said nothing, so the caller had nothing to
 * compare, and a helper that copied a long string into a caller's short
 * buffer was silent.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R423CrossProcStringCopyTest {

    /** The declarations the cases share. */
    private static final String DECL =
            "extern char *strcpy(char *d, const char *s);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The source the callee copies: ninety-nine characters. */
    private static final String SOURCE_99 =
            "  char src[100];\n"
          + "  memset(src, 'C', 99);\n"
          + "  src[99] = '\\0';\n";

    @Test
    @DisplayName("a callee that copies a string says how long that string is")
    void aCalleeThatCopiesAStringSaysHowLongThatStringIs() {
        MiniCase c = MiniCase.builder("r423-cross-proc-strlen",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r423_apply")
                .file("r423strlen.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + SOURCE_99
                        + "  strcpy(buf, src);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the callee copies ninety-nine characters and their terminator "
                        + "into the caller's ten-byte buffer, so the call is the "
                        + "overflow, got: " + findings);
    }

    @Test
    @DisplayName("the same copy into a big enough buffer is quiet")
    void theSameCopyIntoABigEnoughBufferIsQuiet() {
        MiniCase c = MiniCase.builder("r423-cross-proc-strlen-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r423strlenquiet.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + SOURCE_99
                        + "  strcpy(buf, src);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[200];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the caller passes a buffer that holds the copy, so there is "
                        + "nothing to report, got: " + findings);
    }

    @Test
    @DisplayName("a copy whose length is a constant still reports")
    void aCopyWhoseLengthIsAConstantStillReports() {
        MiniCase c = MiniCase.builder("r423-cross-proc-const-control",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r423_apply")
                .file("r423strlenconstcontrol.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + "  char src[32];\n"
                        + "  memset(src, 'C', 32);\n"
                        + "  memcpy(buf, src, 20);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy of twenty bytes into a ten-byte buffer was already "
                        + "reported and has to keep being reported, got: "
                        + findings);
    }

    @Test
    @DisplayName("a copy whose length is the size of its source still reports")
    void aCopyWhoseLengthIsTheSizeOfItsSourceStillReports() {
        MiniCase c = MiniCase.builder("r423-cross-proc-size-control",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r423_apply")
                .file("r423strlensizecontrol.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + "  char src[32];\n"
                        + "  memset(src, 'C', 32);\n"
                        + "  memcpy(buf, src, sizeof(src));\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy of a thirty-two byte source into a ten-byte buffer "
                        + "was already reported and has to keep being reported, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the same copy in the same function still reports")
    void theSameCopyInTheSameFunctionStillReports() {
        MiniCase c = MiniCase.builder("r423-local-strlen-control",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .file("r423strlenlocal.c",
                        DECL
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + SOURCE_99
                        + "  strcpy(buf, src);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy inside one function was already reported and has to "
                        + "keep being reported, got: " + findings);
    }

    @Test
    @DisplayName("a copy that APPENDS is not the callee's business")
    void aCopyThatAppendsIsNotTheCalleesBusiness() {
        MiniCase c = MiniCase.builder("r423-cross-proc-strcat-limitation",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r423strcat.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + SOURCE_99
                        + "  strcat(buf, src);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "an appending copy writes as many bytes as the destination "
                        + "holds already plus the source, and what the "
                        + "destination holds already is the caller's business - "
                        + "so the callee says nothing here.  This is a LIMITATION "
                        + "of the analysis, not a correct program, got: "
                        + findings);
    }
}
