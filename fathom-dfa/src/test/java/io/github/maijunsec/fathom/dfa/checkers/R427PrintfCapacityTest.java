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
 * R427: the SIZE a printf call carries, on the out-of-bounds side.
 *
 * <p>A printf writes into its first argument AT MOST the size its second
 * argument carries:</p>
 *
 * <pre>
 *   char dest[50] = "";
 *   snprintf(dest, strlen(data), "%s", data);
 * </pre>
 *
 * <p>So the size argument is the program's own statement of how much the
 * call is about to write - and when that statement is larger than what
 * the destination holds, the call writes past the end of the buffer.  The
 * whole family was silent before: the checker only ever looked at the
 * copy families.</p>
 *
 * <p>The unit decides what the capacity has to be read in: a narrow printf
 * counts BYTES, a wide one counts ELEMENTS (wide characters).  The wide
 * cell below is the one that tells the two apart - a reader that counted
 * the wide size in bytes would compare four hundred bytes against fifty
 * elements and report a program that fits.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R427PrintfCapacityTest {

    /** The declarations the narrow cases share. */
    private static final String DECL_NARROW =
            "extern void *alloca(unsigned long n);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n"
          + "extern int snprintf(char *str, unsigned long size, const char *format, ...);\n";

    /** The declarations the wide cases share. */
    private static final String DECL_WIDE =
            "extern void *alloca(unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n"
          + "extern int swprintf(wchar_t *str, unsigned long maxlen,"
          + " const wchar_t *format, ...);\n";

    @Test
    @DisplayName("a narrow printf whose size is larger than the destination is reported")
    void aNarrowPrintfWhoseSizeIsLargerThanTheDestinationIsReported() {
        MiniCase c = MiniCase.builder("r427-printf-capacity",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r427_apply")
                .file("r427printfcapacity.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the source holds ninety-nine characters and the destination "
                        + "holds fifty, so the call is about to write more than "
                        + "the destination has - got: " + findings);
    }

    @Test
    @DisplayName("a narrow printf whose size fits the destination is quiet")
    void aNarrowPrintfWhoseSizeFitsTheDestinationIsQuiet() {
        MiniCase c = MiniCase.builder("r427-printf-capacity-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r427printfcapacityquiet.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the source holds forty-nine characters and the destination "
                        + "holds fifty, so the call fits, got: " + findings);
    }

    @Test
    @DisplayName("a wide printf whose size is larger than the destination is reported")
    void aWidePrintfWhoseSizeIsLargerThanTheDestinationIsReported() {
        MiniCase c = MiniCase.builder("r427-wide-printf-capacity",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r427_apply")
                .file("r427wideprintfcapacity.c",
                        DECL_WIDE
                        + "void r427_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the source holds a hundred wide characters and the "
                        + "destination holds fifty, so the call is about to "
                        + "write more than the destination has - got: "
                        + findings);
    }

    @Test
    @DisplayName("a wide printf whose size fits the destination is quiet")
    void aWidePrintfWhoseSizeFitsTheDestinationIsQuiet() {
        MiniCase c = MiniCase.builder("r427-wide-printf-capacity-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r427wideprintfcapacityquiet.c",
                        DECL_WIDE
                        + "void r427_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the source holds forty wide characters and the destination "
                        + "holds fifty, so the call fits, got: " + findings);
    }

    @Test
    @DisplayName("a printf whose literal size is larger than the destination is reported")
    void aPrintfWhoseLiteralSizeIsLargerThanTheDestinationIsReported() {
        // The size does not have to be a length: a literal is the
        // program's statement just as well.
        MiniCase c = MiniCase.builder("r427-printf-literal-size",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r427_apply")
                .file("r427printfliteralsize.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, 100, \"%s\", \"hello\");\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the call says it may write a hundred bytes into a buffer of "
                        + "fifty, so it writes past the end of it - got: "
                        + findings);
    }

    @Test
    @DisplayName("a printf whose size is exactly the destination's capacity is quiet")
    void aPrintfWhoseSizeIsExactlyTheDestinationCapacityIsQuiet() {
        // The boundary: a printf writes AT MOST its size, and the size
        // includes the terminator - so a size that is exactly the
        // capacity still fits.
        MiniCase c = MiniCase.builder("r427-printf-exact-size",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r427printfexactsize.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, 50, \"%s\", \"hello\");\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the call writes at most fifty bytes into a buffer of fifty, "
                        + "so it fits, got: " + findings);
    }
}
