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

import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R421: the COPY of a FILE-SCOPE pointer, on the NULL side.
 *
 * <p>R420 put the COPY of a file-scope pointer into the IR: the global's
 * record carries the VARIABLE the copy takes its value from.  The NULL side
 * never read that fact - the program-wide slot table gave the copy the
 * value UNKNOWN, so a copy of a pointer to the null pointer pointed at
 * nothing, and a copy of a pointer that holds a value that is not null
 * looked like a pointer of unknown provenance.</p>
 *
 * <p>A copy holds what the variable it copies holds: the same value, and the
 * same place.  So the copy of a pointer to the null pointer is a null
 * pointer too - and the copy of a pointer that holds a value that is not
 * null is not a null dereference.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R421GlobalCopySlotTest {

    @Test
    @DisplayName("the copy of a pointer to the null pointer is a null pointer")
    void theCopyOfAPointerToTheNullPointerIsANullPointer() {
        MiniCase c = MiniCase.builder("r421-global-copy-points-to",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r421_apply")
                .file("r421copypointsto.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char **r421_g_pp = &r421_g_null;\n"
                        + "static char **r421_g_copy = r421_g_pp;\n"
                        + "void r421_apply(void) {\n"
                        + "  char **q = r421_g_copy;\n"
                        + "  char *p = *q;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy points at the same variable the pointer it copies "
                        + "points at, so the read reaches the null pointer, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the slot the copy owns holds the value it copied")
    void theSlotTheCopyOwnsHoldsTheValueItCopied() {
        MiniCase c = MiniCase.builder("r421-global-copy-value",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r421_apply")
                .file("r421copyvalue.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char *r421_g_copy = r421_g_null;\n"
                        + "static char **r421_g_pp = &r421_g_copy;\n"
                        + "void r421_apply(void) {\n"
                        + "  char **q = r421_g_pp;\n"
                        + "  char *p = *q;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy holds what the variable it copies holds, so the "
                        + "pointer to the copy reaches the null pointer, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the copy of a pointer that is not null is not a null dereference")
    void theCopyOfAPointerThatIsNotNullIsNotANullDereference() {
        MiniCase c = MiniCase.builder("r421-global-copy-load",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r421copyloadquiet.c",
                        "static char *r421_g_real = \"abc\";\n"
                        + "static char *r421_g_copy = r421_g_real;\n"
                        + "void r421_apply(void) {\n"
                        + "  char c = *r421_g_copy;\n"
                        + "  if (c == 0) { c = 1; }\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy holds the value of a pointer that is not null, so "
                        + "the read through it is not a null dereference, got: "
                        + findings);
    }

    @Test
    @DisplayName("the same shapes without the copy still report")
    void theSameShapesWithoutTheCopyStillReport() {
        MiniCase c = MiniCase.builder("r421-global-points-to-control",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r421_apply")
                .file("r421pointstocontrol.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char **r421_g_pp = &r421_g_null;\n"
                        + "void r421_apply(void) {\n"
                        + "  char **q = r421_g_pp;\n"
                        + "  char *p = *q;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the slot of a file-scope pointer was already covered and has "
                        + "to keep working, got: " + findings);
    }
}
