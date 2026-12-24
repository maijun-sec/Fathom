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
 * R428: the LENGTH that travels through a file-scope pointer.
 *
 * <p>A string length is a fact about a buffer, and a buffer behind a
 * file-scope pointer was filled in <em>another</em> function:</p>
 *
 * <pre>
 *   void fill(void) { char *b = alloca(100); memset(b, 'A', 99);
 *                      global = b; }        // the length is established HERE
 *   void sink(void) { char *d = global;    // and read HERE
 *                      memcpy(dest, d, strlen(d)); }
 * </pre>
 *
 * <p>The reader of a length reads the body of one function, so the length
 * did not travel and the copy was measured against nothing.  The table
 * that answers it is a property of the program, and it is keyed by the
 * scope key of the variable - so the two sides of a file boundary meet on
 * one key when the variable has external linkage.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R428GlobalLengthTest {

    /** The declarations the narrow cases share. */
    private static final String DECL_NARROW =
            "extern void *alloca(unsigned long n);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n";

    /** The declarations the wide cases share. */
    private static final String DECL_WIDE =
            "extern void *alloca(unsigned long n);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n";

    @Test
    @DisplayName("a length that travelled through a file-scope pointer is reported")
    void aLengthThatTravelledThroughAFileScopePointerIsReported() {
        MiniCase c = MiniCase.builder("r428-global-length",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r428_sink")
                .file("r428globallength.c",
                        DECL_NARROW
                        + "static char *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the writer fills ninety-nine characters and the reader copies "
                        + "them into a fifty byte buffer, so the copy writes "
                        + "past the end of the buffer - got: " + findings);
    }

    @Test
    @DisplayName("a length that travelled and fits the destination is quiet")
    void aLengthThatTravelledAndFitsTheDestinationIsQuiet() {
        MiniCase c = MiniCase.builder("r428-global-length-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r428globallengthquiet.c",
                        DECL_NARROW
                        + "static char *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the writer fills forty-nine characters and the reader copies "
                        + "them into a fifty byte buffer, so the copy fits - "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("a WIDE length that travelled through a file-scope pointer is reported")
    void aWideLengthThatTravelledThroughAFileScopePointerIsReported() {
        MiniCase c = MiniCase.builder("r428-global-wide-length",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r428_sink")
                .file("r428globalwidlength.c",
                        DECL_WIDE
                        + "static wchar_t *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  wchar_t *data = r428_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the writer fills ninety-nine wide characters - four hundred "
                        + "bytes - and the reader copies them into a fifty "
                        + "element buffer, so the copy writes past the end of "
                        + "the buffer - got: " + findings);
    }

    @Test
    @DisplayName("a WIDE length that travelled and fits the destination is quiet")
    void aWideLengthThatTravelledAndFitsTheDestinationIsQuiet() {
        MiniCase c = MiniCase.builder("r428-global-wide-length-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r428globalwidlengthquiet.c",
                        DECL_WIDE
                        + "static wchar_t *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  wchar_t *data = r428_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the writer fills forty-nine wide characters and the reader "
                        + "copies them into a fifty element buffer, so the copy "
                        + "fits - got: " + findings);
    }

    @Test
    @DisplayName("a length that travelled across a file boundary is reported")
    void aLengthThatTravelledAcrossAFileBoundaryIsReported() {
        MiniCase c = MiniCase.builder("r428-global-cross-file",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r428_sink")
                .file("r428globalcrossa.c",
                        "extern void *alloca(unsigned long n);\n"
                        + "extern void *memset(void *d, int c, unsigned long n);\n"
                        + "char *r428_global;\n"
                        + "void r428_fill(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n")
                .file("r428globalcrossb.c",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long strlen(const char *s);\n"
                        + "extern char *r428_global;\n"
                        + "void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the writer is in one translation unit and the reader in "
                        + "another, and the variable has external linkage - so "
                        + "the two sides are one object and the length travels "
                        + "- got: " + findings);
    }

    @Test
    @DisplayName("a length that travelled across a file boundary and fits is quiet")
    void aLengthThatTravelledAcrossAFileBoundaryAndFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r428-global-cross-file-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r428globalcrossaquiet.c",
                        "extern void *alloca(unsigned long n);\n"
                        + "extern void *memset(void *d, int c, unsigned long n);\n"
                        + "char *r428_global;\n"
                        + "void r428_fill(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n")
                .file("r428globalcrossbquiet.c",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long strlen(const char *s);\n"
                        + "extern char *r428_global;\n"
                        + "void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the writer fills forty-nine characters, so the copy fits - "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("two writers of one file-scope variable answer with the tightest one")
    void twoWritersOfOneFileScopeVariableAnswerWithTheTightestOne() {
        // Which writer ran last is a question about the order of two
        // calls, and the table does not answer it - so it answers with the
        // tightest of the two.  A smaller bound can only make the check
        // quieter, so the defect that the LONGER writer would have caused
        // is missed rather than invented.
        MiniCase c = MiniCase.builder("r428-global-two-writers",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r428globaltwowriters.c",
                        DECL_NARROW
                        + "static char *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"
                        + "static void r428_fill_long(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n"
                        + "static void r428_fill_short(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 10);\n"
                        + "  data[10] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  r428_fill_long();\n"
                        + "  r428_fill_short();\n"
                        + "  r428_sink();\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the two writers establish ninety-nine and ten characters, and "
                        + "the table answers with the tightest of the two - so "
                        + "the copy is measured against ten characters and "
                        + "fits, got: " + findings);
    }
}
