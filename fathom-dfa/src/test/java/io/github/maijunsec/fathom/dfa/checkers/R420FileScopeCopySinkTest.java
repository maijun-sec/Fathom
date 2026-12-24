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
 * R420: the sink behind the COPY of a FILE-SCOPE pointer.
 *
 * <p>The initializer of a file-scope object has no instruction to live in,
 * so the front end recorded no value for it at all - and the fact was
 * simply not in the IR: a file-scope pointer initialised from another
 * file-scope pointer held nothing, and a call through it reached no sink.
 * </p>
 *
 * <p>The front end now records the initializer of the copy - the VARIABLE
 * it copies - and the reader of the program's function-pointer targets
 * reads that shape as the edge it already knows from a local copy, so the
 * lookup follows the chain to the sink.</p>
 *
 * <p>The test uses only the API HEAD carries, so the OLD side compiles it
 * and goes RED on the reporting cases - the assertion is the behaviour, not
 * the shape of any new class.</p>
 */
class R420FileScopeCopySinkTest {

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r420_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    @Test
    @DisplayName("the sink behind a file-scope copy is reported")
    void theSinkBehindAFileScopeCopyIsReported() {
        MiniCase c = MiniCase.builder("r420-funcptr-copy-file-scope",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r420_apply")
                .file("r420filescopecopy.c", PREAMBLE
                        + "cmd_fn r420_g = &system;\n"
                        + "cmd_fn r420_copy = r420_g;\n"
                        + "void r420_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r420_copy(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the copy holds what the file-scope pointer holds, so the "
                        + "tainted buffer reaches the sink behind it, got: "
                        + findings);
    }

    @Test
    @DisplayName("the chain of file-scope copies reaches the sink")
    void theChainOfFileScopeCopiesReachesTheSink() {
        MiniCase c = MiniCase.builder("r420-funcptr-copy-file-scope-chain",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r420_apply")
                .file("r420filescopechain.c", PREAMBLE
                        + "cmd_fn r420_g = &system;\n"
                        + "cmd_fn r420_copy = r420_g;\n"
                        + "cmd_fn r420_chain = r420_copy;\n"
                        + "void r420_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r420_chain(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the chain has to reach the end, so the copy of a copy holds "
                        + "the sink as well, got: " + findings);
    }

    @Test
    @DisplayName("the copy of a pointer that holds no sink stays quiet")
    void theCopyOfAPointerThatHoldsNoSinkStaysQuiet() {
        MiniCase c = MiniCase.builder("r420-funcptr-copy-file-scope-safe",
                "CWE-78", TaintChecker.class)
                .expect(0)
                .file("r420filescopecopyquiet.c", PREAMBLE
                        + SAFE_TARGET
                        + "cmd_fn r420_g = &r420_safe;\n"
                        + "cmd_fn r420_copy = r420_g;\n"
                        + "void r420_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r420_copy(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(0, findings.size(),
                "the copy holds the address of a function that is not a "
                        + "sink, got: " + findings);
    }

    @Test
    @DisplayName("the file-scope pointer that holds the address still reaches the sink")
    void theFileScopePointerThatHoldsTheAddressStillReachesTheSink() {
        MiniCase c = MiniCase.builder("r420-funcptr-addr-file-scope-control",
                "CWE-78", TaintChecker.class)
                .expect(1)
                .function("r420_apply")
                .file("r420filescopeaddr.c", PREAMBLE
                        + "cmd_fn r420_g = &system;\n"
                        + "void r420_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  r420_g(buf);\n"
                        + "}\n")
                .build();
        List<Finding> findings = MiniCases.run(c);
        assertEquals(1, findings.size(),
                "the address of a sink at file scope was already covered and "
                        + "has to keep working, got: " + findings);
    }
}
