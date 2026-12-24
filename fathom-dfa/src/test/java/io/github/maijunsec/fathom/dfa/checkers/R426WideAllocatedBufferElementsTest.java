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
 * R426: the element COUNT of an allocated buffer, on the out-of-bounds side.
 *
 * <p>An allocation says how many BYTES it hands out, and a wide length is
 * measured in ELEMENTS:</p>
 *
 * <pre>
 *   wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));
 *   wchar_t dest[50] = L"";
 *   wcsncat(dest, data, wcslen(data));
 * </pre>
 *
 * <p>The size of that copy is the length of {@code data}, and the length of
 * {@code data} is the size of the allocation - four hundred bytes, which is
 * a hundred ELEMENTS, not four hundred characters.  The narrow twin of the
 * same program was measured all along, because there the byte count IS the
 * character count; the wide one was silent, because the tracker recorded
 * the byte count in the NARROW table and nothing ever turned it into an
 * element count.</p>
 *
 * <p>The place where the element size is known is the CAST - the allocation
 * has no type, and the cast is what gives the buffer its element type.  So
 * the tracker reads the byte count there and records the element count in
 * the wide table - the same table the wide {@code wmemset} counts go into,
 * because it is the same question: how many wide characters can this buffer
 * hold.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R426WideAllocatedBufferElementsTest {

    /** The declarations the cases share. */
    private static final String DECL =
            "extern void *alloca(unsigned long n);\n"
          + "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n";

    @Test
    @DisplayName("the length of an allocated wide buffer reaches the copy")
    void theLengthOfAnAllocatedWideBufferReachesTheCopy() {
        MiniCase c = MiniCase.builder("r426-wide-allocated-buffer",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r426_apply")
                .file("r426wideallocatedbuffer.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the buffer holds a hundred wide characters and the "
                        + "destination holds fifty, so the copy overflows - and "
                        + "the length of an allocated buffer is the size of the "
                        + "allocation counted in ELEMENTS, got: " + findings);
    }

    @Test
    @DisplayName("the copy of an allocated wide buffer that fits is quiet")
    void theCopyOfAnAllocatedWideBufferThatFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r426-wide-allocated-buffer-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r426wideallocatedbufferquiet.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the buffer holds forty wide characters and the destination "
                        + "holds fifty, so the copy fits, got: " + findings);
    }

    @Test
    @DisplayName("the byte count of the allocation is not the element count")
    void theByteCountOfTheAllocationIsNotTheElementCount() {
        // Forty wide characters are a hundred and sixty BYTES.  A reader
        // that answered with the byte count would compare a hundred and
        // sixty against the hundred the destination holds and report a
        // program that fits - so this case tells the element count apart
        // from the byte count.
        MiniCase c = MiniCase.builder("r426-wide-allocated-buffer-unit",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r426wideallocatedbufferunit.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[100] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "forty wide characters are a hundred and sixty bytes; the "
                        + "destination holds a hundred of them, so the copy "
                        + "fits, got: " + findings);
    }

    @Test
    @DisplayName("the exact length wins over the capacity")
    void theExactLengthWinsOverTheCapacity() {
        MiniCase c = MiniCase.builder("r426-wide-fill-here",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r426_apply")
                .file("r426widefillhere.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the fill is in this function, so the length is ninety-nine - "
                        + "and ninety-nine wide characters do not fit into a "
                        + "destination of fifty, got: " + findings);
    }

    @Test
    @DisplayName("the exact length that fits wins over the capacity too")
    void theExactLengthThatFitsWinsOverTheCapacityToo() {
        MiniCase c = MiniCase.builder("r426-wide-fill-here-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r426widefillherequiet.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the fill is in this function, so the length is forty-nine - "
                        + "and forty-nine wide characters fit into a "
                        + "destination of fifty, got: " + findings);
    }

    @Test
    @DisplayName("the capacity of an allocated wide buffer reaches the copy across a call")
    void theCapacityOfAnAllocatedWideBufferReachesTheCopyAcrossACall() {
        // The fill happens in ANOTHER function, so the caller knows only the
        // CAPACITY of the buffer - and the capacity is what the copy has to
        // be measured against.  This is the shape of the Juliet CWE-806
        // flow 43 family.
        MiniCase c = MiniCase.builder("r426-wide-allocated-buffer-cross-call",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r426_apply")
                .file("r426wideallocatedbuffercrosscall.c",
                        DECL
                        + "void r426_fill(wchar_t *data) {\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "}\n"
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  r426_fill(data);\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the buffer holds a hundred wide characters and the "
                        + "destination holds fifty, so the copy overflows - and "
                        + "the fill being in another function does not change "
                        + "the capacity, got: " + findings);
    }
}
