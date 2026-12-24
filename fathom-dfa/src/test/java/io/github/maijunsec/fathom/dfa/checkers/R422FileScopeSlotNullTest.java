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

import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R422: the SLOT of a FILE-SCOPE pointer, on the NULL side.
 *
 * <p>Reading a file-scope pointer into a local lowers to an ASSIGNMENT,
 * and the checker's global bridge answered one question about it: "is this
 * global WRITTEN null somewhere in the program".  A global that holds the
 * null pointer because of its INITIALIZER, and that nothing ever writes
 * to, is not written null anywhere - and the copy of it was not a null
 * pointer either.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the round's cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R422FileScopeSlotNullTest {

    @Test
    @DisplayName("the copy of a slot that holds the null pointer is the null pointer")
    void theCopyOfASlotThatHoldsTheNullPointerIsTheNullPointer() {
        MiniCase c = MiniCase.builder("r422-global-slot-null",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r422_apply")
                .file("r422slotnull.c",
                        "static char *r422_g_null = 0;\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_null;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the slot holds the null pointer wherever the program is, so "
                        + "the copy of it is the null pointer, got: " + findings);
    }

    @Test
    @DisplayName("a slot with no initializer is zero-initialised")
    void aSlotWithNoInitializerIsZeroInitialised() {
        MiniCase c = MiniCase.builder("r422-global-slot-zero",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r422_apply")
                .file("r422slotzero.c",
                        "static char *r422_g_zero;\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_zero;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "an object with static storage duration is zero-initialised, "
                        + "and a zero-initialised pointer is the null pointer, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the copy of such a slot holds the null pointer too")
    void theCopyOfSuchASlotHoldsTheNullPointerToo() {
        MiniCase c = MiniCase.builder("r422-global-slot-copy",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r422_apply")
                .file("r422slotcopy.c",
                        "static char *r422_g_null = 0;\n"
                        + "static char *r422_g_copy = r422_g_null;\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_copy;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy took the value of the variable it copies when the "
                        + "program started, and that value is the null pointer, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("a slot that is written a value later does not hold null throughout")
    void aSlotThatIsWrittenAValueLaterDoesNotHoldNullThroughout() {
        MiniCase c = MiniCase.builder("r422-global-slot-late",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r422slotlate.c",
                        "static char *r422_g_late = 0;\n"
                        + "void r422_set(void) { r422_g_late = \"abc\"; }\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_late;\n"
                        + "  char c = *p;\n"
                        + "  if (c == 0) { c = 1; }\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the slot holds the null pointer only before the write runs, "
                        + "so it does not hold it throughout, got: " + findings);
    }

    @Test
    @DisplayName("a slot whose value the program does not know is not null throughout")
    void aSlotWhoseValueTheProgramDoesNotKnowIsNotNullThroughout() {
        MiniCase c = MiniCase.builder("r422-global-slot-unknown",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r422slotunknown.c",
                        "static char *r422_g_unknown;\n"
                        + "void r422_set(void) { r422_g_unknown = \"abc\"; }\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_unknown;\n"
                        + "  char c = *p;\n"
                        + "  if (c == 0) { c = 1; }\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the value of the slot is not known, and 'not known' is not "
                        + "the null pointer, got: " + findings);
    }

    @Test
    @DisplayName("the bridge that was already there still reports")
    void theBridgeThatWasAlreadyThereStillReports() {
        MiniCase c = MiniCase.builder("r422-global-written-control",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r422_apply")
                .file("r422written.c",
                        "static char *r422_g_written = \"abc\";\n"
                        + "void r422_set(void) { r422_g_written = 0; }\n"
                        + "void r422_apply(void) {\n"
                        + "  char *p = r422_g_written;\n"
                        + "  *p = 'x';\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "a global that is written null somewhere may be null when it "
                        + "is read, and that bridge has to keep working, got: "
                        + findings);
    }
}
