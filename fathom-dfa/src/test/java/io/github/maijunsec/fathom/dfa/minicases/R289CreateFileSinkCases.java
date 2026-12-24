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
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R289: the Windows file-creation APIs are file-open sinks.
 *
 * <p>The Juliet path-traversal drivers run the base {@code TaintChecker},
 * whose sink family is {@code taint.sinks}. {@code CreateFile} /
 * {@code CreateFileA} / {@code CreateFileW} open a file by name, so a
 * tainted path flowing into one is a path-traversal finding - and the
 * engine's own {@code file-path.sinks} family already listed all three.
 * They were missing from {@code taint.sinks} though, and a sink the
 * checker's family does not name is not a sink: the whole
 * {@code w32CreateFile} sub-family of CWE-36 and CWE-23 was silent
 * because of it.</p>
 *
 * <p>This is the same shape as the wide-char spawn family that was
 * missing once before - see
 * {@code fathom-dfa/docs/JULIET-OPT-2026-07-14.md}.</p>
 */
public final class R289CreateFileSinkCases {

    private R289CreateFileSinkCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern void *CreateFileA(const char *name, unsigned long a, unsigned long b,\n"
            + "    void *c, unsigned long d, unsigned long e, void *f);\n";

    /** The message the file-open sink carries. */
    private static final String PATH = "Tainted value flows into CreateFileA";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: a tainted path reaches the file-creation call ──────────
        out.add(MiniCase.builder("c36-r289-createfile-sink-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message(PATH)
                .source(HEAD
                        + "void bad(void) { char *data; char buf[64]; "
                        + "read(0, buf, 64); data = buf; "
                        + "CreateFileA(data, 0, 0, 0, 0, 0, 0); }\n")
                .build());

        // ── B: the gauges ─────────────────────────────────────────────
        // The name is a constant: nothing to traverse.
        out.add(MiniCase.builder("c36-r289-createfile-literal-quiet", "CWE-36",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void good(void) { CreateFileA(\"fixed.txt\", 0, 0, 0, 0, 0, 0); }\n")
                .build());

        // The path is tainted but the call does not take it.
        out.add(MiniCase.builder("c36-r289-createfile-unrelated-quiet", "CWE-36",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void good2(void) { char buf[64]; read(0, buf, 64); }\n")
                .build());

        return out;
    }
}
