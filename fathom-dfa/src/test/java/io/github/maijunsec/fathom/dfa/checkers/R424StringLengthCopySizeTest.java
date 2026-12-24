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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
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
 * R424: the SIZE of a copy that is written as the LENGTH of the string it
 * copies, on the out-of-bounds side.
 *
 * <p>The size of a copy is often written as {@code strlen(src)} - a CALL,
 * and the value of a call is not something the string-length walk knew:
 * the walk stopped at the call, so the size stayed unknown and the copy
 * that overflowed the buffer was silent.</p>
 *
 * <p>And the walk has a second fault, which this file pins too: the
 * length table is keyed by the BASE name, and every call result shares
 * the base name {@code call} - so the bound of some OTHER call answered
 * for the length.  The old engine therefore measured a copy of three
 * characters with the bound of a {@code memset} somewhere else in the
 * function, and called it an overflow.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R424StringLengthCopySizeTest {

    /** The declarations the cases share. */
    private static final String DECL =
            "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n";

    /** A source that holds forty characters. */
    private static final String LONG_SOURCE =
            "AAAAABBBBBCCCCC DDDDDEEEEFFFFFGGGGGHHHHH";

    @Test
    @DisplayName("a copy whose size is the length of its source is measured")
    void aCopyWhoseSizeIsTheLengthOfItsSourceIsMeasured() {
        MiniCase c = MiniCase.builder("r424-strlen-size",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensize.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the source holds ninety-nine characters and the destination "
                        + "holds fifty, so the copy overflows, got: " + findings);
    }

    @Test
    @DisplayName("the same copy of a source that fits is quiet")
    void theSameCopyOfASourceThatFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r424-strlen-size-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r424strlensizequiet.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the source holds forty-nine characters and the destination "
                        + "holds fifty, so the copy fits, got: " + findings);
    }

    @Test
    @DisplayName("the scaled shape - the one the corpus writes - is measured")
    void theScaledShapeTheOneTheCorpusWritesIsMeasured() {
        MiniCase c = MiniCase.builder("r424-strlen-size-scaled",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensizescaled.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data) * sizeof(char));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the size is the length times the element size, and the shape "
                        + "is a different one from the bare length, got: "
                        + findings);
    }

    @Test
    @DisplayName("the size is measured from the source the length call names")
    void theSizeIsMeasuredFromTheSourceTheLengthCallNames() {
        MiniCase c = MiniCase.builder("r424-strlen-size-literal",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensizeliteral.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100] = \"" + LONG_SOURCE + "\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the source holds forty characters and the destination holds "
                        + "ten, so the copy overflows - and the length is the "
                        + "only thing that says so, got: " + findings);
    }

    @Test
    @DisplayName("another string's length does not measure this copy")
    void anotherStringsLengthDoesNotMeasureThisCopy() {
        MiniCase c = MiniCase.builder("r424-strlen-size-other-buffer",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r424strlenotherbuffer.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char other[100];\n"
                        + "  memset(other, 'A', 99);\n"
                        + "  char data[100] = \"abc\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy is three characters into a ten-byte buffer, and the "
                        + "ninety-nine characters of the OTHER buffer say "
                        + "nothing about it, got: " + findings);
    }

    @Test
    @DisplayName("a copy whose size is a constant still reports")
    void aCopyWhoseSizeIsAConstantStillReports() {
        MiniCase c = MiniCase.builder("r424-strlen-size-control",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensizecontrol.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, 20);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy of twenty bytes into a ten-byte buffer was already "
                        + "reported and has to keep being reported, got: "
                        + findings);
    }

    @Test
    @DisplayName("the wide copy measures the wide length of its source")
    void theWideCopyMeasuresTheWideLengthOfItsSource() {
        MiniCase c = MiniCase.builder("r424-strlen-size-wide",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensizewide.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the wide source holds ninety-nine elements and the wide "
                        + "destination holds fifty, so the copy overflows - and "
                        + "the wide length is the only thing that says so, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the wide copy of a source that fits is quiet")
    void theWideCopyOfASourceThatFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r424-strlen-size-wide-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r424strlensizewidequiet.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the wide source holds forty-nine elements and the wide "
                        + "destination holds fifty, so the copy fits, got: "
                        + findings);
    }

    @Test
    @DisplayName("the wide copy whose size is scaled by the element size is measured")
    void theWideCopyWhoseSizeIsScaledByTheElementSizeIsMeasured() {
        MiniCase c = MiniCase.builder("r424-strlen-size-wide-scaled",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r424_apply")
                .file("r424strlensizewidescaled.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the size is the wide length times the element size - a byte "
                        + "count - and the destination holds fifty elements, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the wide copy that fits is quiet - the byte count is not an element count")
    void theWideCopyThatFitsIsQuietTheByteCountIsNotAnElementCount() {
        MiniCase c = MiniCase.builder("r424-strlen-size-wide-scaled-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r424strlensizewidescaledquiet.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy is forty-nine wide elements - 196 bytes - into a "
                        + "fifty-element buffer of 200 bytes, so it fits, and "
                        + "the byte count must not be compared with an "
                        + "element count, got: " + findings);
    }

    @Test
    @DisplayName("a source whose length the program does not know stays quiet")
    void aSourceWhoseLengthTheProgramDoesNotKnowStaysQuiet() {
        MiniCase c = MiniCase.builder("r424-strlen-size-unknown",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r424strlensizeunknown.c",
                        DECL
                        + "extern char *r424_source(char *s);\n"
                        + "void r424_apply(void) {\n"
                        + "  char *data = r424_source(0);\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the length of the source is not known, and 'not known' is not "
                        + "a length, so the copy says nothing - the "
                        + "conservative direction, got: " + findings);
    }
}
