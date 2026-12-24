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
 * R425: the BASE NAME of a variable is not an identity, on the out-of-bounds
 * side.
 *
 * <p>Two places in the string-length reader took the base name for an
 * identity:</p>
 *
 * <p>the cycle guard - every call result shares the base name
 * {@code call}, so the guard that stops a walk from going in circles
 * called the <i>second</i> call result of a function a repeat, and the
 * walk stopped one call short of the allocation that holds the length;</p>
 *
 * <p>the length tables - two locals of one function can share their base
 * name, and the table had one entry for the name, and the entry of a set
 * is the TIGHTEST one: the longer of the two strings was measured with
 * the shorter one's bound, and the overflow that was really there was not
 * reported.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R425BaseNameIsNotAnIdentityTest {

    /** The declarations the cases share. */
    private static final String DECL =
            "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n"
          + "extern char *strncat(char *d, const char *s, unsigned long n);\n"
          + "extern void *alloca(unsigned long n);\n";

    @Test
    @DisplayName("the length of an allocated buffer reaches the copy")
    void theLengthOfAnAllocatedBufferReachesTheCopy() {
        MiniCase c = MiniCase.builder("r425-alloca-buffer",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r425_apply")
                .file("r425allocabuffer.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  char dest[50] = \"\";\n"
                        + "  strncat(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the buffer holds a hundred characters and the destination "
                        + "holds fifty, so the copy overflows - and the length "
                        + "of an allocated buffer is the size of the "
                        + "allocation, got: " + findings);
    }

    @Test
    @DisplayName("the copy of an allocated buffer that fits is quiet")
    void theCopyOfAnAllocatedBufferThatFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r425-alloca-buffer-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r425allocabufferquiet.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char *data = (char *)alloca(40);\n"
                        + "  char dest[50] = \"\";\n"
                        + "  strncat(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the buffer holds forty characters and the destination holds "
                        + "fifty, so the copy fits, got: " + findings);
    }

    @Test
    @DisplayName("the outer of two locals of the same name keeps its own bound")
    void theOuterOfTwoLocalsOfTheSameNameKeepsItsOwnBound() {
        MiniCase c = MiniCase.builder("r425-shadowed-local",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r425_apply")
                .file("r425shadowedlocal.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  {\n"
                        + "    char data[10];\n"
                        + "    memset(data, 'B', 9);\n"
                        + "    data[9] = '\\0';\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the outer buffer holds ninety-nine characters and the "
                        + "destination holds fifty, so the copy overflows - and "
                        + "the inner buffer's nine characters say nothing "
                        + "about it, got: " + findings);
    }

    @Test
    @DisplayName("the same copy of a source that fits is quiet")
    void theSameCopyOfASourceThatFitsIsQuiet() {
        MiniCase c = MiniCase.builder("r425-shadowed-local-quiet",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r425shadowedlocalquiet.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  {\n"
                        + "    char data[10];\n"
                        + "    memset(data, 'B', 9);\n"
                        + "    data[9] = '\\0';\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the outer buffer holds forty-nine characters and the "
                        + "destination holds fifty, so the copy fits, got: "
                        + findings);
    }

    @Test
    @DisplayName("the shorter of the two is not measured with the longer one's bound")
    void theShorterOfTheTwoIsNotMeasuredWithTheLongersBound() {
        MiniCase c = MiniCase.builder("r425-shadowed-local-short-outer",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(0)
                .file("r425shadowedlocalshortouter.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 9);\n"
                        + "  data[9] = '\\0';\n"
                        + "  {\n"
                        + "    char data[100];\n"
                        + "    memset(data, 'B', 99);\n"
                        + "    data[99] = '\\0';\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the outer buffer holds nine characters, so the copy fits - "
                        + "the inner buffer's ninety-nine characters are not "
                        + "the outer buffer's length, got: " + findings);
    }

    @Test
    @DisplayName("the bound of a variable that a loop re-assigns still holds")
    void theBoundOfAVariableThatALoopReAssignsStillHolds() {
        MiniCase c = MiniCase.builder("r425-alloca-buffer-loop",
                "CWE-119", OutOfBoundsChecker.class)
                .expect(1)
                .function("r425_apply")
                .file("r425allocabufferloop.c",
                        DECL
                        + "void r425_apply(int n) {\n"
                        + "  char *data;\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < n; i++) {\n"
                        + "    data = (char *)alloca(100);\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  strncat(dest, data, strlen(data));\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the buffer holds a hundred characters and the destination "
                        + "holds fifty, so the copy overflows - and a name that "
                        + "a loop gives several versions to still carries one "
                        + "bound, got: " + findings);
    }
}
