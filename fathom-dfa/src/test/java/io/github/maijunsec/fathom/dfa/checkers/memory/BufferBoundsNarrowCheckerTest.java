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
package io.github.maijunsec.fathom.dfa.checkers.memory;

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
 * R161: CWE-119 / CWE-121 / CWE-122 narrow-whitelist checker.
 *
 * <p>Detects three canonical patterns from the R160 NVD catalog:</p>
 * <ol>
 *   <li><b>Pattern A</b> — strcpy/strcat/sprintf into local array
 *       (CVE-2024-7795: Autel stack-based buffer overflow).</li>
 *   <li><b>Pattern B</b> — memcpy/memmove with attacker-controlled length
 *       (CVE-2025-11721: Firefox memory-safety bug variant).</li>
 *   <li><b>Pattern C</b> — array access with external index
 *       (CVE-2024-7966: Skia out-of-bounds memory access).
 *       Covers both ArrayLoad and ArrayStore.</li>
 * </ol>
 *
 * <p>Each test exercises a single CVE-grounded pattern in isolation,
 * plus a regression-guard test for a properly-bounded memcpy.</p>
 */
class BufferBoundsNarrowCheckerTest {

    private static final String RULE = "BufferBoundsNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(BufferBoundsNarrowChecker.class)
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
                .addClass(BufferBoundsNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("BufferBoundsNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    /**
     * Pattern A: strcpy into local array fires.
     * Mirrors CVE-2024-7795 (Autel MaxiCharger stack overflow).
     */
    @Test
    void patternAStrcpyIntoLocalArrayFires() {
        String src = "#include <string.h>\n"
                   + "int bad(const char *input) {\n"
                   + "    char token[32];\n"
                   + "    strcpy(token, input);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one BUFFER_BOUNDS_NARROW finding for strcpy "
                + "into local array, got " + n);
    }

    /**
     * Pattern A negative: strcpy with string-literal source should NOT fire,
     * because the source is a compile-time constant and cannot overflow the
     * destination.
     */
    @Test
    void patternAStrcpyWithLiteralSourceDoesNotFire() {
        String src = "#include <string.h>\n"
                   + "int ok(void) {\n"
                   + "    char token[32];\n"
                   + "    strcpy(token, \"hello\");\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for strcpy with "
                + "compile-time literal source, got " + n);
    }

    /**
     * Pattern B: memcpy with attacker-controlled size fires.
     * Mirrors CVE-2025-11721 (Firefox memory-safety bug variant).
     */
    @Test
    void patternBMemcpyWithVarSizeFires() {
        String src = "#include <string.h>\n"
                   + "int bad(unsigned char *data, size_t n) {\n"
                   + "    unsigned char buffer[64];\n"
                   + "    memcpy(buffer, data, n);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one BUFFER_BOUNDS_NARROW finding for "
                + "memcpy with variable size, got " + n);
    }

    /**
     * Pattern C: ArrayLoad with attacker-controlled index fires.
     * Mirrors CVE-2024-7966 (Skia out-of-bounds memory access).
     */
    @Test
    void patternCArrayLoadWithVarIndexFires() {
        String src = "int bad(unsigned char *buf, int index) {\n"
                   + "    return buf[index];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one BUFFER_BOUNDS_NARROW finding for "
                + "ArrayLoad with variable index, got " + n);
    }

    /**
     * Pattern C-store: ArrayStore with attacker-controlled index fires.
     * Same CVE family as ArrayLoad — covers for-loop body equivalents
     * where the attacker controls the write index.
     */
    @Test
    void patternCArrayStoreWithVarIndexFires() {
        String src = "int bad(unsigned char *buf, int index, unsigned char val) {\n"
                   + "    buf[index] = val;\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one BUFFER_BOUNDS_NARROW finding for "
                + "ArrayStore with variable index, got " + n);
    }

    /**
     * Pattern D: the copy takes the size of the WHOLE object and writes
     * it into a FIELD of it - the field is sixteen bytes, the object is
     * twenty-four.
     */
    @Test
    void patternDCopyOfWholeObjectIntoFieldFires() {
        String src = "typedef struct { char first[16]; void *second; } holder;\n"
                   + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "void bad(void) {\n"
                   + "    holder s;\n"
                   + "    memcpy(s.first, \"hello\", sizeof(s));\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a copy that does "
                + "not fit the field it writes into, got " + n);
    }

    /**
     * Pattern D, quiet twin: the same code with the size of the FIELD.
     * Sixteen bytes into sixteen bytes fits.
     */
    @Test
    void patternDCopyOfFieldIntoFieldIsQuiet() {
        String src = "typedef struct { char first[16]; void *second; } holder;\n"
                   + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "void ok(void) {\n"
                   + "    holder s;\n"
                   + "    memcpy(s.first, \"hello\", sizeof(s.first));\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for a copy that fits "
                + "the field it writes into, got " + n);
    }

    /**
     * Pattern D: the copy writes more than the allocation holds.  The
     * destination is a pointer, so its size is the size of the
     * allocation - fifty bytes, against a copy of a hundred.
     */
    @Test
    void patternDCopyBiggerThanTheAllocationFires() {
        String src = "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void bad(void) {\n"
                   + "    char *data = (char *)malloc(50);\n"
                   + "    char src[100];\n"
                   + "    memcpy(data, src, 100);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a copy that is "
                + "bigger than the allocation it writes into, got " + n);
    }

    /**
     * Pattern D, quiet twin: the allocation is as big as the copy.
     */
    @Test
    void patternDCopyThatFitsTheAllocationIsQuiet() {
        String src = "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void ok(void) {\n"
                   + "    char *data = (char *)malloc(100);\n"
                   + "    char src[100];\n"
                   + "    memcpy(data, src, 100);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for a copy that fits "
                + "the allocation it writes into, got " + n);
    }

    /**
     * Pattern D: the field of a heap object, reached through the
     * pointer.  The field's type says how big the field is, and that
     * type survives the pointer.
     */
    @Test
    void patternDCopyOfWholeObjectIntoHeapFieldFires() {
        String src = "typedef struct { char first[16]; void *second; } holder;\n"
                   + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void bad(void) {\n"
                   + "    holder *p = (holder *)malloc(sizeof(holder));\n"
                   + "    memcpy(p->first, \"hello\", sizeof(*p));\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a copy that does "
                + "not fit the field of a heap object, got " + n);
    }

    /**
     * Pattern D: a size that is NOT a constant says nothing about how
     * big the destination is, so the new shape stays quiet.
     *
     * <p>The copy is still reported - once - by Pattern B, whose
     * question is "is the size attacker controlled?".  The count is
     * therefore one: a second finding would mean the destination
     * overflow was reported as well, and that question has no
     * answer here.</p>
     */
    @Test
    void patternDWithAVariableSizeIsNotADestinationOverflow() {
        String src = "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                   + "extern void *malloc(unsigned long m);\n"
                   + "void maybe(void, unsigned long n) {\n"
                   + "    char *data = (char *)malloc(50);\n"
                   + "    memcpy(data, \"hello\", n);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a copy whose size "
                + "is not a constant (the attacker-controlled size), and no "
                + "destination overflow on top of it, got " + n);
    }

    /**
     * R337: the strcpy shape now compares the LENGTH of the source's
     * string with the CAPACITY of the destination.  A string of
     * ninety-nine characters is a hundred bytes with its terminator,
     * and the destination holds fifty.
     */
    @Test
    void patternAStrcpyLongerThanTheDestinationFires() {
        String src = "extern char *strcpy(char *d, const char *s);\n"
                   + "extern void *memset(void *d, int c, unsigned long n);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void bad(void) {\n"
                   + "    char *data = (char *)malloc(50);\n"
                   + "    char source[100];\n"
                   + "    memset(source, 'C', 99);\n"
                   + "    source[99] = '\\0';\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a strcpy whose "
                + "string does not fit the destination, got " + n);
    }

    /**
     * R337, quiet twin: the destination holds the string.
     */
    @Test
    void patternAStrcpyThatFitsTheDestinationIsQuiet() {
        String src = "extern char *strcpy(char *d, const char *s);\n"
                   + "extern void *memset(void *d, int c, unsigned long n);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void ok(void) {\n"
                   + "    char *data = (char *)malloc(100);\n"
                   + "    char source[100];\n"
                   + "    memset(source, 'C', 99);\n"
                   + "    source[99] = '\\0';\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for a strcpy whose "
                + "string fits the destination, got " + n);
    }

    /**
     * R337: a string whose length is NOT known says nothing about the
     * destination, so the old shape applies - the capability is not
     * lost when the new question cannot be answered.
     */
    @Test
    void patternAStrcpyWithAnUnknownLengthStillFires() {
        String src = "extern char *strcpy(char *d, const char *s);\n"
                   + "extern void *malloc(unsigned long n);\n"
                   + "void maybe(void) {\n"
                   + "    char *data = (char *)malloc(50);\n"
                   + "    char *source = (char *)malloc(100);\n"
                   + "    strcpy(data, source);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a strcpy whose "
                + "source length is unknown, got " + n);
    }

    /**
     * R337: the destination is a FIELD of a struct, and the field is
     * too small.
     */
    @Test
    void patternAStrcpyIntoAFieldThatIsTooSmallFires() {
        String src = "typedef struct { char first[50]; void *second; } holder;\n"
                   + "extern char *strcpy(char *d, const char *s);\n"
                   + "extern void *memset(void *d, int c, unsigned long n);\n"
                   + "void bad(void) {\n"
                   + "    holder s;\n"
                   + "    char source[100];\n"
                   + "    memset(source, 'C', 99);\n"
                   + "    source[99] = '\\0';\n"
                   + "    strcpy(s.first, source);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(1, n,
                "expected one BUFFER_BOUNDS_NARROW finding for a strcpy into a "
                + "field that is too small, got " + n);
    }

    /**
     * R337, quiet twin: the field is big enough.
     */
    @Test
    void patternAStrcpyIntoAFieldThatFitsIsQuiet() {
        String src = "typedef struct { char first[100]; void *second; } holder;\n"
                   + "extern char *strcpy(char *d, const char *s);\n"
                   + "extern void *memset(void *d, int c, unsigned long n);\n"
                   + "void ok(void) {\n"
                   + "    holder s;\n"
                   + "    char source[100];\n"
                   + "    memset(source, 'C', 99);\n"
                   + "    source[99] = '\\0';\n"
                   + "    strcpy(s.first, source);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for a strcpy into a "
                + "field that is big enough, got " + n);
    }

    /**
     * Regression guard: a function with no calls/array access must not fire.
     */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    int y = x + 1;\n"
                   + "    return y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no BUFFER_BOUNDS_NARROW finding for trivial "
                + "arithmetic function, got " + n);
    }

    /**
     * Sanity: build the program directly (without checker registry)
     * to confirm the test harness can parse the C source.
     */
    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "#include <string.h>\n"
            + "int bad(const char *input) {\n"
            + "    char token[32];\n"
            + "    strcpy(token, input);\n"
            + "    return 0;\n"
            + "}\n",
            "#include <string.h>\n"
            + "int bad(unsigned char *data, size_t n) {\n"
            + "    unsigned char buffer[64];\n"
            + "    memcpy(buffer, data, n);\n"
            + "    return 0;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
