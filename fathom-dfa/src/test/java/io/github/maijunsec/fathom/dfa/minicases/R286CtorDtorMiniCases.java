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
 * R286: the C++ class whose constructor writes the field and whose
 * destructor sinks it - the Juliet "83" flow variant.
 *
 * <p>Two things stood between the engine and that shape, and they stood
 * in different layers.</p>
 *
 * <p><b>The front end lost the sink.</b>  The destructor sinks the format
 * string with a single-argument {@code printf(data)}.  In C++ that
 * statement is ambiguous - a declaration of a variable named {@code data}
 * of type {@code printf}, or a call - and the grammar resolves it in
 * favour of the declaration when it cannot see that {@code printf} is a
 * function.  It cannot see it here, because the class is declared in a
 * header the runner never reads, so the statement arrived as a
 * declaration and the sink was not in the IR at all.</p>
 *
 * <p><b>The analysis lost the taint.</b>  The source is in the
 * constructor and the sink is in the destructor, so the taint has to
 * travel through the field the constructor wrote.  The class-field link
 * was there, but the call site that hands the field to a helper was
 * dropped: the check that asks "does the caller have a reachable taint
 * source" looked only inside the caller's own body, and the destructor
 * has no source of its own - the constructor has it.</p>
 *
 * <p>The gauges are the point.  A destructor with no tainted source
 * behind it must stay quiet, the good half of the family must stay
 * quiet, and a class whose field nobody tainted must stay quiet - so
 * each of those is pinned here as well.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R286CtorDtorMiniCases {

    private R286CtorDtorMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int printf(const char *fmt, ...);\n"
            + "extern int fprintf(void *s, const char *fmt, ...);\n"
            + "extern void *stdout;\n"
            + "extern char *strcpy(char *d, const char *s);\n";

    /**
     * The shape of the corpus: the class is declared in a header the
     * parser never sees - the runner has no include paths - so the
     * out-of-line member definitions are all the parser has.
     */
    private static final String CLASS_MEMBERS =
            "#include \"cls.h\"\n"
            + "namespace N {\n"
            + "C::C(char * d) { data = d; }\n"
            + "C::~C() { printf(data); }\n"
            + "}\n";

    /** The message the format-string sink carries. */
    private static final String FMT = "Tainted format string flows into printf";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the sink in the destructor, the source in the constructor ──
        // The constructor writes the field and reads the source into it;
        // the destructor sinks the field.
        out.add(MiniCase.builder("c134-r286-ctor-dtor-sink-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message(FMT)
                .source(HEAD
                        + "#include \"cls.h\"\n"
                        + "namespace N {\n"
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "C::~C() { printf(data); }\n"
                        + "}\n")
                .build());

        // The same shape on a helper: the destructor hands the field to a
        // sink helper instead of sinking it itself.  The call site is the
        // one the caller's own body cannot vouch for.
        out.add(MiniCase.builder("c134-r286-ctor-dtor-helper-report", "CWE-134",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted format string flows into fprintf via badSink")
                .source(HEAD
                        + "#include \"cls.h\"\n"
                        + "namespace N {\n"
                        + "static void badSink(char * data) { fprintf(stdout, data); }\n"
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "C::~C() { badSink(data); }\n"
                        + "}\n")
                .build());

        // ── B: the gauges ─────────────────────────────────────────────
        // The destructor sinks the field, but nothing tainted it.
        out.add(MiniCase.builder("c134-r286-ctor-dtor-no-source-quiet", "CWE-134",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD + CLASS_MEMBERS)
                .build());

        // The good half of the family: the format string is a literal and
        // the field is only an argument.
        out.add(MiniCase.builder("c134-r286-ctor-dtor-good-sink-quiet", "CWE-134",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "#include \"cls.h\"\n"
                        + "namespace N {\n"
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "C::~C() { printf(\"%s\\n\", data); }\n"
                        + "}\n")
                .build());

        // The field holds a fixed string, so the sink is not a finding.
        out.add(MiniCase.builder("c134-r286-ctor-dtor-clean-field-quiet", "CWE-134",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "#include \"cls.h\"\n"
                        + "namespace N {\n"
                        + "C::C(char * d) { data = d; strcpy(data, \"fixed\"); }\n"
                        + "C::~C() { printf(data); }\n"
                        + "}\n")
                .build());

        return out;
    }
}
