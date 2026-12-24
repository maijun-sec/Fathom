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
 * R283: the taint that travels through a global across two translation
 * units.
 *
 * <p>R279 pinned the same flow for a global <em>array</em> and for a
 * static global inside one unit. The shape the Juliet "68" flow variant
 * uses is different on both counts: the global is a
 * <em>pointer</em>, it has external linkage, and the unit that writes it
 * is not the unit that reads it - the writer calls the reader's helper,
 * and the helper is where the sink sits.</p>
 *
 * <p>That is the shape the whole "68" cell of the corpus rests on, so
 * it is pinned here in the spelling the corpus uses as well: the C++
 * families put their functions in a namespace and name them without the
 * CWE prefix, so the entry point is {@code bad} and the helper that
 * carries the sink is {@code badSink}.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R283CrossTuGlobalMiniCases {

    private R283CrossTuGlobalMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "extern int fopen(const char *path, const char *mode);\n"
            + "extern char *strcpy(char *d, const char *s);\n";

    /** The message the command-execution sink carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The message the file-open sink carries. */
    private static final String PATH = "Tainted value flows into fopen";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // The writer unit fills the global, the sink unit reads it and
        // hands it to the sink.  The finding belongs to the helper in
        // the second unit - the entry point `bad` is in the first one.
        out.add(MiniCase.builder("c78-r283-cross-tu-global-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("writer.c", HEAD
                        + "char *r283BadData;\n"
                        + "void bad(void) { char buf[64]; read(0, buf, 64); "
                        + "r283BadData = buf; }\n")
                .file("sink.c", HEAD
                        + "extern char *r283BadData;\n"
                        + "void badSink(void) { char *data = r283BadData; "
                        + "system(data); }\n")
                .build());

        // The good half of the family: the global holds a fixed string,
        // so the sink is not a finding.
        out.add(MiniCase.builder("c78-r283-cross-tu-global-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("writer.c", HEAD
                        + "char *r283GoodG2BData;\n"
                        + "void goodG2B(void) { char buf[64]; "
                        + "strcpy(buf, \"/tmp/file.txt\"); "
                        + "r283GoodG2BData = buf; }\n")
                .file("sink.c", HEAD
                        + "extern char *r283GoodG2BData;\n"
                        + "void goodG2BSink(void) { char *data = r283GoodG2BData; "
                        + "system(data); }\n")
                .build());

        // The same flow into a file name (CWE-36).
        out.add(MiniCase.builder("c36-r283-cross-tu-global-fopen-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message(PATH)
                .file("writer.c", HEAD
                        + "char *r283BadData;\n"
                        + "void bad(void) { char buf[64]; read(0, buf, 64); "
                        + "r283BadData = buf; }\n")
                .file("sink.c", HEAD
                        + "extern char *r283BadData;\n"
                        + "void badSink(void) { char *data = r283BadData; "
                        + "fopen(data, \"wb+\"); }\n")
                .build());

        // Two units' statics of the same name are two objects, so the
        // taint of the writer does not reach the reader.
        out.add(MiniCase.builder("c78-r283-cross-tu-global-static-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("writer.c", HEAD
                        + "static char *r283BadData;\n"
                        + "void bad(void) { char buf[64]; read(0, buf, 64); "
                        + "r283BadData = buf; }\n")
                .file("sink.c", HEAD
                        + "static char *r283BadData;\n"
                        + "void badSink(void) { char *data = r283BadData; "
                        + "system(data); }\n")
                .build());

        // The writer unit on its own: the global is filled but nothing
        // in this unit sinks it.
        out.add(MiniCase.builder("c78-r283-cross-tu-global-writer-only-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("writer.c", HEAD
                        + "char *r283BadData;\n"
                        + "void bad(void) { char buf[64]; read(0, buf, 64); "
                        + "r283BadData = buf; }\n")
                .build());

        // The spelling the C++ corpus uses: the functions sit in a
        // namespace and carry no CWE prefix, so the entry point is
        // `bad` and the helper that carries the sink is `badSink`.
        out.add(MiniCase.builder("c36-r283-cross-tu-global-cpp-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message(PATH)
                .file("writer.cpp", HEAD
                        + "namespace probe {\n"
                        + "char *badData;\n"
                        + "char *goodG2BData;\n"
                        + "void bad() { char buf[64]; read(0, buf, 64); "
                        + "badData = buf; badSink(); }\n"
                        + "void goodG2B() { char buf[64]; "
                        + "strcpy(buf, \"/tmp/file.txt\"); goodG2BData = buf; "
                        + "goodG2BSink(); }\n"
                        + "void good() { goodG2B(); }\n"
                        + "}\n")
                .file("sink.cpp", HEAD
                        + "namespace probe {\n"
                        + "extern char *badData;\n"
                        + "extern char *goodG2BData;\n"
                        + "void badSink() { char *data = badData; "
                        + "fopen(data, \"wb+\"); }\n"
                        + "void goodG2BSink() { char *data = goodG2BData; "
                        + "fopen(data, \"wb+\"); }\n"
                        + "}\n")
                .build());

        return out;
    }
}
