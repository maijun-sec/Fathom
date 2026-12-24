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
 * R285: the taint that travels through a struct passed by value.
 *
 * <p>The cross-function summary used to say only <em>which</em> parameter
 * of the callee reaches the sink.  A value that reaches the sink through
 * a member of that parameter - a struct the caller filled member by
 * member - was not recognised at all: the summary held no entry for it
 * and the caller's chain had nothing to meet, so the taint crossed into
 * the callee and stopped there.</p>
 *
 * <p>That is the shape the Juliet "67" flow variant uses, and it is the
 * largest group of misses left in the CWE-134 corpus: the caller fills
 * one member of a struct and hands the struct to a sink helper in
 * another file.</p>
 *
 * <p>The member is named by its ordinal, not by its name, because the
 * members of a union share one storage slot - two names, one location -
 * and the ordinal is the one identity both sides of a call agree on.</p>
 *
 * <p>The gauges are the point.  A tainted member says nothing about the
 * other members of the same struct, a struct nobody tainted says nothing
 * at all, and the good half of a Juliet family has to stay clean - so
 * each of those is pinned here as well, and a rule that spreads too far
 * says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R285StructValueMiniCases {

    private R285StructValueMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "extern int fopen(const char *path, const char *mode);\n"
            + "extern int fprintf(void *s, const char *fmt, ...);\n"
            + "extern void *stdout;\n"
            + "extern char *strcpy(char *d, const char *s);\n";

    /** The message the format-string sink carries. */
    private static final String FMT = "Tainted format string flows into fprintf";

    /** The message the command-execution sink carries. */
    private static final String CMD = "Tainted value flows into system";

    /** The message the file-open sink carries. */
    private static final String PATH = "Tainted value flows into fopen";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the struct passed by value ────────────────────────────
        // The caller fills one member of the struct and hands the whole
        // struct to the sink helper.
        out.add(MiniCase.builder("c134-r285-struct-value-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message(FMT)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { fprintf(stdout, b.first); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        // The same shape across a file boundary: the caller in one unit,
        // the sink in another.  That is the shape the corpus uses.
        out.add(MiniCase.builder("c134-r285-struct-value-xtu-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message(FMT)
                .file("caller.c",
                        HEAD
                        + "struct box { char *first; };\n"
                        + "extern void sink(struct box b);\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .file("sink.c",
                        HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { fprintf(stdout, b.first); }\n")
                .build());

        // Which member carries the taint is the caller's business, and
        // the callee reads that same member.
        out.add(MiniCase.builder("c134-r285-struct-value-second-member-report",
                        "CWE-134", TaintChecker.class)
                .expect(1)
                .message(FMT)
                .source(HEAD
                        + "struct box { char *first; char *second; };\n"
                        + "void sink(struct box b) { fprintf(stdout, b.second); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.second = buf; sink(b); }\n")
                .build());

        // The gauge of the member: the caller fills the FIRST member and
        // the callee reads the SECOND one.  Two members of one struct are
        // two places.
        out.add(MiniCase.builder("c134-r285-struct-value-other-member-quiet",
                        "CWE-134", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *first; char *second; };\n"
                        + "void sink(struct box b) { fprintf(stdout, b.second); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        // The good half of the family: the member holds a fixed string,
        // so the sink is not a finding.
        out.add(MiniCase.builder("c134-r285-struct-value-clean-source-quiet",
                        "CWE-134", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { fprintf(stdout, b.first); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "strcpy(buf, \"fixed\"); b.first = buf; sink(b); }\n")
                .build());

        // The other good half: the data is tainted but the sink uses it
        // as an argument, not as the format string.
        out.add(MiniCase.builder("c134-r285-struct-value-good-sink-quiet",
                        "CWE-134", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { fprintf(stdout, \"%s\\n\", b.first); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        // The same shape on the other sinks: the mechanism is not tied to
        // the format-string family.
        out.add(MiniCase.builder("c78-r285-struct-value-system-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(CMD)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { system(b.first); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        out.add(MiniCase.builder("c36-r285-struct-value-fopen-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message(PATH)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box b) { fopen(b.first, \"wb+\"); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        // ── B: a union passed by value ───────────────────────────────
        // The members of a union share one storage slot, so the member
        // the caller writes and the member the callee reads are the same
        // location - and the ordinal says so on both sides.
        out.add(MiniCase.builder("c134-r285-union-value-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message(FMT)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void sink(union box b) { fprintf(stdout, b.second); }\n"
                        + "void f(void) { union box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(b); }\n")
                .build());

        // ── C: the shape the mechanism does not reach yet ────────────
        // A struct handed over by POINTER: the callee reads the member
        // out of the object the parameter points at, which is one step
        // deeper than the member of a struct passed by value.
        out.add(MiniCase.builder("c134-r285-struct-pointer-known-gap", "CWE-134",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source(HEAD
                        + "struct box { char *first; };\n"
                        + "void sink(struct box *b) { fprintf(stdout, b->first); }\n"
                        + "void f(void) { struct box b; char buf[64]; "
                        + "read(0, buf, 64); b.first = buf; sink(&b); }\n")
                .build());

        return out;
    }
}
