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
 * R412: the callback is a FILE-SCOPE function pointer.
 *
 * <p>R401 covered a function pointer that a function holds in its own
 * LOCAL variable: the binding and the call sat in the same function, so
 * the engine could read the binding off the function's own table.  This
 * round is the other half of the object: a file-scope function pointer is
 * ONE object of the whole program, so the binding may sit in a function
 * that has nothing to do with the call - or in another translation unit
 * altogether.</p>
 *
 * <p>The gap was in the FRONT END: the declarator of a pointer-to-function
 * carries its name on a nested declarator, so the declaration was dropped
 * - and with it the fact that the object is a file-scope one at all.
 * Without that fact the scope table had no key for the name, so the
 * binding was filed as a local one and only the function that made it
 * could see it.  The analysis side needed nothing: once the declaration
 * is registered, the binding travels with the OBJECT.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R412FunctionPointerGlobalTest {

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r412_print(int v);\n"
            + "static int *r412_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r412_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The caller of the file-scope callback. */
    private static final String CALLER =
            "extern void r412_print(int v);\n"
            + "static int *(*r412_get)(void);\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n";

    /** The binder: another function of the same unit. */
    private static final String BINDER =
            "extern int *r412_badTarget(void);\n"
            + "static int *(*r412_get)(void);\n"
            + "void r412_bind(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "}\n";

    @Test
    @DisplayName("a binding made in another function reaches the call")
    void aBindingMadeInAnotherFunctionReachesTheCall() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-cross-function",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r412_apply")
                .file("r412cross.c", TARGETS + CALLER + BINDER)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the target the program binds may return null and another "
                        + "function reads the value it got, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r412_apply".equals(findings.get(0).function().name()),
                "the finding has to sit on the function that reads the value, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the target that does not fail keeps the call site quiet")
    void theTargetThatDoesNotFailKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-safe",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r412safe.c", TARGETS + CALLER
                        + "extern int *r412_goodTarget(void);\n"
                        + "static int *(*r412_get)(void);\n"
                        + "void r412_bind(void) {\n"
                        + "  r412_get = r412_goodTarget;\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the target does not return null, so the call site is not a "
                        + "defect, got: " + findings);
    }

    @Test
    @DisplayName("the caller that checks the value keeps the call site quiet")
    void theCallerThatChecksTheValueKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-guarded",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r412guard.c", TARGETS
                        + "extern void r412_print(int v);\n"
                        + "static int *(*r412_get)(void);\n"
                        + "void r412_apply(void) {\n"
                        + "  int *p = r412_get();\n"
                        + "  if (p != 0) {\n"
                        + "    r412_print(*p);\n"
                        + "  }\n"
                        + "}\n" + BINDER)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the caller checks the value before it reads it, so a null "
                        + "result is harmless, got: " + findings);
    }

    @Test
    @DisplayName("a binding made in a function of its own reaches the call")
    void aBindingMadeInAFunctionOfItsOwnReachesTheCall() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-apart",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r412_apply")
                .file("r412apart.c", TARGETS + CALLER
                        + "extern int *r412_badTarget(void);\n"
                        + "static int *(*r412_get)(void);\n"
                        + "void r412_setUp(void) {\n"
                        + "  r412_get = r412_badTarget;\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the binding sits in a function that is neither the caller "
                        + "nor the callee, got: " + findings);
    }

    @Test
    @DisplayName("a binding made in another translation unit reaches the call")
    void aBindingMadeInAnotherTranslationUnitReachesTheCall() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-cross-file",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r412_apply")
                .file("r412bind.c",
                        "static int *r412_badTarget(void) {\n"
                        + "  return 0;\n"
                        + "}\n"
                        + "int *(*r412_get)(void);\n"
                        + "void r412_bind(void) {\n"
                        + "  r412_get = r412_badTarget;\n"
                        + "}\n")
                .file("r412call.c",
                        "extern void r412_print(int v);\n"
                        + "int *(*r412_get)(void);\n"
                        + "void r412_apply(void) {\n"
                        + "  int *p = r412_get();\n"
                        + "  r412_print(*p);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the callback has external linkage, so it is one object for "
                        + "the whole program, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r412_apply".equals(findings.get(0).function().name()),
                "the finding has to sit on the function that reads the value, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the same shape with the binding and the call together keeps working")
    void theSameShapeWithTheBindingAndTheCallTogetherKeepsWorking() {
        MiniCase c = MiniCase.builder("r412-funcptr-global-same-function",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r412_badPath")
                .file("r412same.c", TARGETS
                        + "static int *(*r412_get)(void);\n"
                        + "void r412_badPath(void) {\n"
                        + "  r412_get = r412_badTarget;\n"
                        + "  int *p = r412_get();\n"
                        + "  r412_print(*p);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the binding and the call in one function were already "
                        + "covered, got: " + findings);
    }
}
