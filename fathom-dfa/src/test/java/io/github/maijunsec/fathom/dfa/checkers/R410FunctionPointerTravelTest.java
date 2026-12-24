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
 * R410: the RESULT of a call through a function pointer that arrives as a
 * parameter, and TRAVELS ON to another function that reads it.
 *
 * <p>The fact is still split between the two sides of the call: the callee
 * says "the result of the call through my parameter reaches a
 * dereference", and the caller says "the target I bind may return null".
 * Neither side can say the whole thing, so the two statements have to meet
 * at the call site - and the verdict lands on the caller, the function
 * that chose the target.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R410FunctionPointerTravelTest {

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r410_print(int v);\n"
            + "static int *r410_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r410_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The reader: it lives in ANOTHER function. */
    private static final String CONSUMER =
            "static void r410_consume(int *p) {\n"
            + "  r410_print(*p);\n"
            + "}\n";

    /** The callee: it hands the result on. */
    private static final String CALLEE =
            "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n";

    /** The same callee, but it CHECKS the result before it hands it on. */
    private static final String CALLEE_GUARDED =
            "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  if (p != 0) {\n"
            + "    r410_consume(p);\n"
            + "  }\n"
            + "}\n";

    /** The caller that binds the target that may return null. */
    private static final String CALLER_BAD =
            "extern int *r410_badTarget(void);\n"
            + "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_badPath(void) {\n"
            + "  r410_apply(r410_badTarget);\n"
            + "}\n";

    /** The caller that binds the target that does not fail. */
    private static final String CALLER_GOOD =
            "extern int *r410_goodTarget(void);\n"
            + "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_goodPath(void) {\n"
            + "  r410_apply(r410_goodTarget);\n"
            + "}\n";

    @Test
    @DisplayName("the result of the callback reaches a reader in another function")
    void theResultOfTheCallbackReachesAReaderInAnotherFunction() {
        MiniCase c = MiniCase.builder("r410-funcptr-result-travel",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r410_badPath")
                .file("r410travel.c", TARGETS + CONSUMER + CALLEE + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the target the caller binds may return null and the result "
                        + "reaches a reader, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r410_badPath".equals(findings.get(0).function().name()),
                "the finding has to sit on the caller, got: " + findings);
    }

    @Test
    @DisplayName("the target that does not fail keeps the call site quiet")
    void theTargetThatDoesNotFailKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r410-funcptr-result-travel-good",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r410travel.c", TARGETS + CONSUMER + CALLEE + CALLER_GOOD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the target does not return null, so the call site is not a "
                        + "defect, got: " + findings);
    }

    @Test
    @DisplayName("the callee that checks the result keeps the call site quiet")
    void theCalleeThatChecksTheResultKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r410-funcptr-result-travel-guarded",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r410guarded.c",
                        TARGETS + CONSUMER + CALLEE_GUARDED + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the callee checks the result before it hands it on, so a "
                        + "null result is harmless, got: " + findings);
    }

    @Test
    @DisplayName("the result that travels through two functions is found too")
    void theResultThatTravelsThroughTwoFunctionsIsFoundToo() {
        MiniCase c = MiniCase.builder("r410-funcptr-result-travel-two-hops",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r410_badPath")
                .file("r410chain.c", TARGETS + CONSUMER
                        + "static void r410_mid(int *p) {\n"
                        + "  r410_consume(p);\n"
                        + "}\n"
                        + "extern void r410_apply(int *(*get)(void));\n"
                        + "void r410_apply(int *(*get)(void)) {\n"
                        + "  int *p = get();\n"
                        + "  r410_mid(p);\n"
                        + "}\n"
                        + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the result travels through two functions before anybody "
                        + "reads it, got: " + findings);
    }

    @Test
    @DisplayName("the same shape with the pointer as a local keeps working")
    void theSameShapeWithThePointerAsALocalKeepsWorking() {
        MiniCase c = MiniCase.builder("r410-funcptr-result-travel-local",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r410_badPath")
                .file("r410local.c", TARGETS + CONSUMER
                        + "extern int *r410_badTarget(void);\n"
                        + "void r410_badPath(void) {\n"
                        + "  int *(*get)(void) = r410_badTarget;\n"
                        + "  int *p = get();\n"
                        + "  r410_consume(p);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer as a local of the caller was already covered, "
                        + "got: " + findings);
    }
}
