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
package org.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import org.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R282: the taint that travels through a C++ reference.
 *
 * <p>A C++ reference does not hold a value - it <em>names</em> an object.
 * {@code char * &r = data;} makes {@code r} another name for {@code data},
 * so a value {@code data} receives afterwards is seen through {@code r}.</p>
 *
 * <p>The TAC used to lower the binding as a copy, which froze the value at
 * the moment of the binding: {@code r} held whatever {@code data} held then,
 * which for the Juliet shape is nothing, because the taint arrives later.
 * The binding now holds the ADDRESS of the object and every read of the
 * name loads through it, which is the shape a pointer to the object has -
 * and the analysis already knew what to do with that.</p>
 *
 * <p>This is the shape the Juliet "33" flow variant uses - a C++ reference
 * to the tainted data within the same function - and it was missed in
 * every file of every taint family that has it.</p>
 *
 * <p>A reference PARAMETER is a different shape and is pinned here too:
 * the parameter holds the caller's value already, so reading it is the
 * parameter's own value and no load belongs there.  The cases below are
 * what keeps the two apart.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R282ReferenceMiniCases {

    private R282ReferenceMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int recv(int sock, char *buf, int len, int flags);\n"
            + "extern int system(const char *cmd);\n"
            + "extern int printf(const char *fmt, ...);\n";

    /** The message the command-execution sink carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The message the format-string sink carries. */
    private static final String FMT = "Tainted format string flows into printf";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the reference sees what the object holds NOW ────────────
        // The object is tainted AFTER the binding, and the sink reads
        // the reference: the value the reference names is the value the
        // object holds at the sink.
        out.add(MiniCase.builder("c78-r282-reference-read-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "read(0, buf, 64); data = buf; system(r); }\n")
                .build());

        // The Juliet "33" shape: the reference is copied into a local
        // that shadows the object, and the sink reads that local.
        out.add(MiniCase.builder("c78-r282-reference-shadow-copy-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "read(0, buf, 64); data = buf; "
                        + "{ char *d = r; system(d); } }\n")
                .build());

        // The same shape with the corpus's own ingredients: the object
        // points at an array and the taint arrives through a socket.
        out.add(MiniCase.builder("c78-r282-juliet33-shape-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char *data; char * &dataRef = data; "
                        + "char dataBuffer[100] = \"\"; data = dataBuffer; "
                        + "recv(3, (char *)(data + 0), 99, 0); "
                        + "{ char *d = dataRef; system(d); } }\n")
                .build());

        // The object is already tainted when the binding is made.
        out.add(MiniCase.builder("c78-r282-reference-tainted-object-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data = buf; "
                        + "char * &r = data; read(0, buf, 64); system(r); }\n")
                .build());

        // Two sinks read the same reference: the reference names one
        // object, so both reads see the same taint.
        out.add(MiniCase.builder("c78-r282-reference-two-reads-report", "CWE-78",
                        TaintChecker.class)
                .expect(2)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "read(0, buf, 64); data = buf; system(r); system(r); }\n")
                .build());

        // The format-string sink, the other family the "33" variant is
        // in.
        out.add(MiniCase.builder("c134-r282-printf-reference-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message(FMT)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "read(0, buf, 64); data = buf; printf(r); }\n")
                .build());

        // ── B: what stays quiet ───────────────────────────────────────
        // A reference nobody tainted.
        out.add(MiniCase.builder("c78-r282-clean-reference-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "data = buf; system(r); }\n")
                .build());

        out.add(MiniCase.builder("c134-r282-printf-clean-reference-quiet", "CWE-134",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "data = buf; printf(r); }\n")
                .build());

        // A plain copy is a snapshot: it holds the value the object had
        // at the moment of the copy, and a later taint does not reach it.
        // That is the correct answer for a copy, and the reference must
        // not behave like one.
        out.add(MiniCase.builder("c78-r282-plain-copy-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char *r = data; "
                        + "read(0, buf, 64); data = buf; system(r); }\n")
                .build());

        // ── C: a reference PARAMETER is not a binding ─────────────────
        // The parameter holds the caller's value already, so reading it
        // is the parameter's own value - no load, no new taint.
        out.add(MiniCase.builder("c78-r282-reference-parameter-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(char * &p) { system(p); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); put(buf); }\n")
                .build());

        // The write through a reference parameter reaches the caller's
        // object: the parameter is an alias of the argument.
        out.add(MiniCase.builder("c78-r282-reference-parameter-write-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(char * &p) { char buf[64]; "
                        + "read(0, buf, 64); p = buf; }\n"
                        + "void f(void) { char *data; put(data); system(data); }\n")
                .build());

        // A reference bound to a TEMPORARY keeps the copy: a temporary is
        // not an object, so there is no address to bind to.  The value
        // still reaches the sink - the copy carries it - and the class
        // of the temporary stays readable off the call that made it,
        // which is what the R263 member dispatch needs.
        out.add(MiniCase.builder("c78-r282-reference-to-temporary-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "extern char *getenv(const char *name);\n"
                        + "void f(void) { char * &r = getenv(\"X\"); system(r); }\n")
                .build());

        out.add(MiniCase.builder("c78-r282-reference-to-clean-temporary-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "extern char *getClean(void);\n"
                        + "void f(void) { char * &r = getClean(); system(r); }\n")
                .build());

        // ── D: what is still open ─────────────────────────────────────
        // A write THROUGH the reference does not reach the object it
        // names: the binding holds the object's address, and the store
        // through that address does not taint the object itself.
        out.add(MiniCase.builder("c78-r282-write-through-reference-gap", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; char *data; char * &r = data; "
                        + "read(0, buf, 64); r = buf; system(data); }\n")
                .build());

        // The same for a member of an object type: the write through the
        // reference does not reach the member.
        out.add(MiniCase.builder("c78-r282-struct-reference-write-gap", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("mini.cpp", HEAD
                        + "struct S { char *f; };\n"
                        + "void f(void) { char buf[64]; struct S s; struct S &r = s; "
                        + "read(0, buf, 64); r.f = buf; system(s.f); }\n")
                .build());

        // A reference bound at FILE SCOPE is not a binding of one
        // function, so the per-function table does not hold it and the
        // read stays the plain read of a variable.
        out.add(MiniCase.builder("c78-r282-file-scope-reference-gap", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("mini.cpp", HEAD
                        + "char *data; char * &dataRef = data;\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "data = buf; system(dataRef); }\n")
                .build());

        return out;
    }
}
