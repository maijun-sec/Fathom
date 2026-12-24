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

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R413: the SINK is behind a function pointer.
 *
 * <p>The taint checker decides whether a call is a sink by the NAME the
 * call carries.  A direct call carries the name of the function it goes
 * to; a call through a function pointer carries the name of the POINTER,
 * and that name is no function's name - so the call was not a sink, and
 * the value that reached it was never reported.</p>
 *
 * <p>The pointer's VALUE is the name of the function it holds, and the IR
 * says so.  The table that holds the bindings was the null-dereference
 * checker's own, so the taint side could not see it - and the two sides
 * could name the same pointer's target differently.  R413 made the table
 * a reader of the program and gave both sides the same one.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R413FunctionPointerSinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r413_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a local function pointer is reported")
    void theSinkBehindALocalFunctionPointerIsReported() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-local",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r413_apply")
                .file("r413local.c", PREAMBLE
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer holds a sink and the tainted buffer reaches it, "
                        + "got: " + findings);
        assertTrue(findings.get(0).function() != null
                        && "r413_apply".equals(findings.get(0).function().name()),
                "the finding has to sit on the function that calls through the "
                        + "pointer, got: " + findings);
    }

    @Test
    @DisplayName("the sink behind a file-scope function pointer is reported")
    void theSinkBehindAFileScopeFunctionPointerIsReported() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-cross-function",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r413_apply")
                .file("r413cross.c", PREAMBLE
                        + "cmd_fn r413_cb;\n"
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r413_cb(buf);\n"
                        + "}\n"
                        + "void r413_bind(void) {\n"
                        + "  r413_cb = system;\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the binding sits in another function, but the pointer is one "
                        + "object of the program, got: " + findings);
    }

    @Test
    @DisplayName("the sink behind a function pointer bound in another unit is reported")
    void theSinkBehindAFunctionPointerBoundInAnotherUnitIsReported() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-cross-file",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r413_apply")
                .file("r413bind.c", PREAMBLE
                        + "cmd_fn r413_cb;\n"
                        + "void r413_bind(void) {\n"
                        + "  r413_cb = system;\n"
                        + "}\n")
                .file("r413call.c", PREAMBLE
                        + "cmd_fn r413_cb;\n"
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r413_cb(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer has external linkage, so it is one object for the "
                        + "whole program, got: " + findings);
    }

    @Test
    @DisplayName("the pointer that holds a target which is not a sink stays quiet")
    void thePointerThatHoldsATargetWhichIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r413safe.c", PREAMBLE
                        + SAFE_TARGET
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = r413_safe;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the target is not a sink, so the call site is not a defect, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the pointer that holds nothing stays quiet")
    void thePointerThatHoldsNothingStaysQuiet() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-unbound",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r413unbound.c", PREAMBLE
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the pointer holds no function, so there is no sink to report, "
                        + "got: " + findings);
    }

    @Test
    @DisplayName("the direct call to the same sink is still reported")
    void theDirectCallToTheSameSinkIsStillReported() {
        MiniCase c = MiniCase.builder("r413-funcptr-sink-direct",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r413_apply")
                .file("r413direct.c", PREAMBLE
                        + "void r413_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  system(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the direct call was already covered and has to keep working, "
                        + "got: " + findings);
    }
}
