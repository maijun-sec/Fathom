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

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.minicases.MiniCase;
import io.github.maijunsec.fathom.dfa.minicases.MiniCases;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R414: the SINK is behind a function pointer that holds the ADDRESS of
 * the sink.
 *
 * <p>The front end lowers {@code cmd_fn fn = &amp;system;} into a
 * constant that carries an address - in TAC the address of an object is a
 * VALUE inside a constant, and the operand kinds are only variables and
 * constants.  The reader of the program's function-pointer targets knew a
 * string constant and a variable that names a function, but not this
 * shape: the binding was never recorded, so the taint side never saw a
 * sink at the call.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour,
 * not the shape of any new class.</p>
 */
class R414FunctionPointerAddressSinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r414_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a function pointer that holds an address is reported")
    void theSinkBehindAnAddressIsReported() {
        MiniCase c = MiniCase.builder("r414-funcptr-addr-local",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r414_apply")
                .file("r414local.c", PREAMBLE
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = &system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer holds the address of a sink and the tainted "
                        + "buffer reaches it, got: " + findings);
    }

    @Test
    @DisplayName("the address of a target that is not a sink stays quiet")
    void theAddressOfATargetThatIsNotASinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r414-funcptr-addr-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r414safe.c", PREAMBLE
                        + SAFE_TARGET
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = &r414_safe;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the address names a function that is not a sink, got: "
                        + findings);
    }

    @Test
    @DisplayName("the address bound in another function is reported")
    void theAddressBoundInAnotherFunctionIsReported() {
        MiniCase c = MiniCase.builder("r414-funcptr-addr-cross-function",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r414_apply")
                .file("r414cross.c", PREAMBLE
                        + "cmd_fn r414_cb;\n"
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r414_cb(buf);\n"
                        + "}\n"
                        + "void r414_bind(void) {\n"
                        + "  r414_cb = &system;\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the binding sits in another function, but the pointer is one "
                        + "object of the program, got: " + findings);
    }

    @Test
    @DisplayName("the address bound in another unit is reported")
    void theAddressBoundInAnotherUnitIsReported() {
        MiniCase c = MiniCase.builder("r414-funcptr-addr-cross-file",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r414_apply")
                .file("r414bind.c", PREAMBLE
                        + "cmd_fn r414_cb;\n"
                        + "void r414_bind(void) {\n"
                        + "  r414_cb = &system;\n"
                        + "}\n")
                .file("r414call.c", PREAMBLE
                        + "cmd_fn r414_cb;\n"
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r414_cb(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the pointer has external linkage, so it is one object for the "
                        + "whole program, got: " + findings);
    }

    @Test
    @DisplayName("the address of a variable is not a function reference")
    void theAddressOfAVariableIsNotAFunctionReference() {
        MiniCase c = MiniCase.builder("r414-funcptr-addr-of-variable",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r414var.c", PREAMBLE
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  char *p = &buf[0];\n"
                        + "  read(0, buf, 64);\n"
                        + "  (void)p;\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the address of a variable names no function, got: " + findings);
    }

    @Test
    @DisplayName("the same shape without the address is still reported")
    void theSameShapeWithoutTheAddressIsStillReported() {
        MiniCase c = MiniCase.builder("r414-funcptr-plain-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r414_apply")
                .file("r414plain.c", PREAMBLE
                        + "void r414_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  cmd_fn fn = system;\n"
                        + "  read(0, buf, 64);\n"
                        + "  fn(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the direct shape was already covered and has to keep working, "
                        + "got: " + findings);
    }
}
