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
 * R284: the taint that travels through a union.
 *
 * <p>The members of a union share one storage slot.  A write through one
 * member is a write through all of them, so a read through another member
 * has to see it.  The Juliet "34" flow variant is exactly that: the data
 * is written through one member of a union and read back through another
 * one, and the sink sits on the value that comes out.</p>
 *
 * <p>The members of a <em>struct</em> do not share anything, and that is
 * the contrast this file pins as well: the fix must not make the two
 * kinds of aggregate behave alike.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R284UnionMiniCases {

    private R284UnionMiniCases() {}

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

        // The shape the corpus uses: the data is written through one
        // member of the union and read back through another one.
        out.add(MiniCase.builder("c78-r284-union-alias-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; union box b; "
                        + "read(0, buf, 64); b.first = buf; system(b.second); }\n")
                .build());

        // The same member both ways: the write and the read are the same
        // slot, so the taint has to be there.
        out.add(MiniCase.builder("c78-r284-union-same-member-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; union box b; "
                        + "read(0, buf, 64); b.first = buf; system(b.first); }\n")
                .build());

        // The other way round: which member is written and which one is
        // read does not matter, they share the slot.
        out.add(MiniCase.builder("c78-r284-union-reverse-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; union box b; "
                        + "read(0, buf, 64); b.second = buf; system(b.first); }\n")
                .build());

        // The good half of the family: the value in the union is a fixed
        // string, so the sink is not a finding.
        out.add(MiniCase.builder("c78-r284-union-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; union box b; "
                        + "strcpy(buf, \"/tmp/file.txt\"); "
                        + "b.first = buf; system(b.second); }\n")
                .build());

        // The contrast: the members of a struct share nothing, so the
        // write through the first one does not reach the second one.
        out.add(MiniCase.builder("c78-r284-struct-members-stay-apart-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.first = buf; system(b.second); }\n")
                .build());

        // The spelling the corpus uses: the union is behind a typedef.
        out.add(MiniCase.builder("c36-r284-union-typedef-fopen-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message(PATH)
                .source(HEAD
                        + "typedef union { char *first; char *second; } boxType;\n"
                        + "void f(void) { char buf[64]; boxType b; "
                        + "read(0, buf, 64); b.first = buf; fopen(b.second, \"wb+\"); }\n")
                .build());

        // Two unions are two objects: a write in one does not reach the
        // other.
        out.add(MiniCase.builder("c78-r284-two-unions-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "void f(void) { char buf[64]; union box a; union box c; "
                        + "read(0, buf, 64); a.first = buf; system(c.second); }\n")
                .build());

        // A union inside a struct: the union's own members still share
        // their slot.
        out.add(MiniCase.builder("c78-r284-union-in-struct-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "union box { char *first; char *second; };\n"
                        + "struct outer { union box inner; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.inner.first = buf; "
                        + "system(o.inner.second); }\n")
                .build());

        return out;
    }
}
