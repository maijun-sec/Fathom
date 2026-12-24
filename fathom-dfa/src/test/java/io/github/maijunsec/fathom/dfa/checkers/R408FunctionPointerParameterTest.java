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
 * R408: a function pointer that arrives as a formal parameter.
 *
 * <p>The pointer is the callee's parameter, so the callee does not know
 * which function the pointer holds - only the caller that bound it does.
 * The verdict therefore belongs to the call site, and it has to be
 * per call site: the same helper, called with two different targets,
 * gives two different verdicts.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting case - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R408FunctionPointerParameterTest {

    /** The two sinks: one checks its pointer, one does not. */
    private static final String SINKS =
            "extern void r408_print(int value);\n"
            + "void r408_badSink(int *p) {\n"
            + "  r408_print(*p);\n"
            + "}\n"
            + "void r408_goodSink(int *p) {\n"
            + "  if (p != 0) {\n"
            + "    r408_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** The helper: the pointer arrives as ITS parameter. */
    private static final String HELPER =
            "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_apply(void (*fp)(int *), int *p) {\n"
            + "  fp(p);\n"
            + "}\n";

    /** The caller that binds the pointer to the sink that does not check. */
    private static final String CALLER_BAD =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply(r408_badSink, p);\n"
            + "}\n";

    /** The caller that binds the pointer to the sink that DOES check. */
    private static final String CALLER_GOOD =
            "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply(r408_goodSink, p);\n"
            + "}\n";

    /** The helper that only HANDS the pointer on to another helper. */
    private static final String HELPER_CHAIN =
            "extern void r408_apply2(void (*fp)(int *), int *p);\n"
            + "extern void r408_apply1(void (*fp)(int *), int *p);\n"
            + "void r408_apply2(void (*fp)(int *), int *p) {\n"
            + "  fp(p);\n"
            + "}\n"
            + "void r408_apply1(void (*fp)(int *), int *p) {\n"
            + "  r408_apply2(fp, p);\n"
            + "}\n";

    /** The caller of the chain. */
    private static final String CALLER_CHAIN =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_apply1(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply1(r408_badSink, p);\n"
            + "}\n";

    /** The helper that hands the pointer its OWN local. */
    private static final String HELPER_OWN_LOCAL =
            "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_apply(void (*fp)(int *), int *p) {\n"
            + "  int local = 7;\n"
            + "  fp(&local);\n"
            + "}\n";

    /** The caller that binds the pointer through a local of its own. */
    private static final String CALLER_LOCAL_BIND =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*local)(int *) = r408_badSink;\n"
            + "  r408_apply(local, p);\n"
            + "}\n";

    @Test
    @DisplayName("the call site binds the pointer and the null reaches the sink")
    void theCallSiteBindsTheFunctionPointer() {
        MiniCase c = MiniCase.builder("r408-funcptr-param",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r408_badPath")
                .file("r408param.c", SINKS + HELPER + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the null pointer handed to the target of the function "
                        + "pointer has to be reported at the call site, got: "
                        + findings);
        assertTrue(findings.get(0).function() != null
                        && "r408_badPath".equals(findings.get(0).function().name()),
                "the finding has to sit on the caller, got: " + findings);
    }

    @Test
    @DisplayName("the target that checks the pointer keeps the call site quiet")
    void theCheckedTargetKeepsTheCallSiteQuiet() {
        MiniCase c = MiniCase.builder("r408-funcptr-param-good",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r408param.c", SINKS + HELPER + CALLER_GOOD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the sink checks its pointer, so the call site is not a "
                        + "defect, got: " + findings);
    }

    @Test
    @DisplayName("the binding follows the pointer one function further")
    void theBindingFollowsTheChain() {
        MiniCase c = MiniCase.builder("r408-funcptr-param-chain",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r408_badPath")
                .file("r408chain.c", SINKS + HELPER_CHAIN + CALLER_CHAIN)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the helper that only hands the pointer on still passes the "
                        + "null to the target, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r408_badPath".equals(findings.get(0).function().name()),
                "the finding has to sit on the caller, got: " + findings);
    }

    @Test
    @DisplayName("the helper's own local is not the caller's null pointer")
    void theHelpersOwnLocalIsNotTheCallersNull() {
        MiniCase c = MiniCase.builder("r408-funcptr-param-own-local",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(0)
                .file("r408ownlocal.c", SINKS + HELPER_OWN_LOCAL + CALLER_BAD)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the pointer receives the helper's own local, so the "
                        + "caller's null pointer never reaches the target, got: "
                        + findings);
    }

    @Test
    @DisplayName("the caller may bind the pointer through a local of its own")
    void theCallerMayBindThePointerThroughALocal() {
        MiniCase c = MiniCase.builder("r408-funcptr-param-local-bind",
                "CWE-476", NullPtrDereferenceChecker.class)
                .expect(1)
                .function("r408_badPath")
                .file("r408localbind.c", SINKS + HELPER + CALLER_LOCAL_BIND)
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the binding is the caller's statement, wherever the caller "
                        + "keeps the pointer, got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r408_badPath".equals(findings.get(0).function().name()),
                "the finding has to sit on the caller, got: " + findings);
    }
}
