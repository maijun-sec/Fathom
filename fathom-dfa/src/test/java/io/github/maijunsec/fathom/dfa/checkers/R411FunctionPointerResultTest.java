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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R411: the RESULT of a call through a function pointer that arrives as a
 * parameter, and that the callee RETURNS to the caller.
 *
 * <p>Three halves meet at the call site: the callee says "my return value
 * is the result of the call through my parameter", the caller says "the
 * target I bind may return null", and the caller reads the value.  The
 * verdict lands on the caller, the function that chose the target.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R411FunctionPointerResultTest {

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r411_print(int v);\n"
            + "static int *r411_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r411_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The callee: it RETURNS the result of the call through its parameter. */
    private static final String CALLEE =
            "extern int *r411_apply(int *(*get)(void));\n"
            + "int *r411_apply(int *(*get)(void)) {\n"
            + "  return get();\n"
            + "}\n";

    /** The caller that binds the target that may return null. */
    private static final String CALLER_BAD =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_apply(int *(*get)(void));\n"
            + "void r411_badPath(void) {\n"
            + "  int *p = r411_apply(r411_badTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n";

    /** The caller that binds the target that does not fail. */
    private static final String CALLER_GOOD =
            "extern int *r411_goodTarget(void);\n"
            + "extern int *r411_apply(int *(*get)(void));\n"
            + "void r411_goodPath(void) {\n"
            + "  int *p = r411_apply(r411_goodTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n";

    @Test
    @DisplayName("the returned result reaches a dereference in the caller")
    void theReturnedResultReachesADereferenceInTheCaller() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r411_badPath")
                .file("r411returned.c", TARGETS + CALLEE + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the target the caller binds may return null and the caller "
                        + "reads the value it got back, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r411_badPath".equals(findings.get(0).function().name()),
                "the finding has to sit on the caller, got: " + findings);
    }

    @Test
    @DisplayName("the target that does not fail keeps the call site quiet")
    void theTargetThatDoesNotFailKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned-good",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r411returned.c", TARGETS + CALLEE + CALLER_GOOD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the target does not return null, so the call site is not a "
                        + "defect, got: " + findings);
    }

    @Test
    @DisplayName("the caller that checks the value keeps the call site quiet")
    void theCallerThatChecksTheValueKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned-guarded",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r411guarded.c", TARGETS + CALLEE
                        + "extern int *r411_badTarget(void);\n"
                        + "extern int *r411_apply(int *(*get)(void));\n"
                        + "void r411_badPath(void) {\n"
                        + "  int *p = r411_apply(r411_badTarget);\n"
                        + "  if (p != 0) {\n"
                        + "    r411_print(*p);\n"
                        + "  }\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the caller checks the value before it reads it, so a null "
                        + "result is harmless, got: " + findings);
    }

    @Test
    @DisplayName("the result returned through a copy reaches a dereference too")
    void theResultReturnedThroughACopyReachesADereferenceToo() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned-copy",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r411_badPath")
                .file("r411copy.c", TARGETS
                        + "extern int *r411_apply(int *(*get)(void));\n"
                        + "int *r411_apply(int *(*get)(void)) {\n"
                        + "  int *p = get();\n"
                        + "  return p;\n"
                        + "}\n"
                        + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the callee returns a copy of the result, so the reader has "
                        + "to follow the copy chain, got: " + findings);
    }

    @Test
    @DisplayName("a callee that returns something else keeps the call site quiet")
    void aCalleeThatReturnsSomethingElseKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned-other",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r411other.c", TARGETS
                        + "extern int *r411_apply(int *(*get)(void));\n"
                        + "int *r411_apply(int *(*get)(void)) {\n"
                        + "  int local = 7;\n"
                        + "  return &local;\n"
                        + "}\n"
                        + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the callee returns something that is not the result of the "
                        + "call through its parameter, so the target says "
                        + "nothing about it, got: " + findings);
    }

    @Test
    @DisplayName("the same shape with the pointer as a local keeps working")
    void theSameShapeWithThePointerAsALocalKeepsWorking() {
        MiniCase c = MiniCase.builder("r411-funcptr-result-returned-local",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r411_badPath")
                .file("r411local.c", TARGETS
                     + "extern int *r411_badTarget(void);\n"
                     + "void r411_badPath(void) {\n"
                     + "  int *(*get)(void) = r411_badTarget;\n"
                     + "  int *p = get();\n"
                     + "  r411_print(*p);\n"
                     + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer as a local of the caller was already covered, "
                        + "got: " + findings);
    }
}
