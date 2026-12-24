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
 * R288: the class field that reaches the sink <em>through a
 * conversion</em>.
 *
 * <p>R286 made the Juliet "83" / "84" flow variants fire when the
 * destructor sinks the field itself - {@code fopen(data, "wb+")}.  The
 * stream variants of the same families sink a <em>converted</em> field
 * instead - {@code inputFile.open((char *)data)} - and those stayed
 * silent.  Two things stood in the way, and they stood in different
 * layers.</p>
 *
 * <p><b>The TAC builder never stamped the field.</b>  The class-field
 * key is stamped on every variable that <em>reads</em> the field.  The
 * destructor reads it inside a cast, so the variable the sink sees is
 * a temporary the cast produced, and the only appearance of the field
 * itself was in the cast instruction - a kind the R450 sweep did not
 * reach.  The destructor therefore carried no class-field key at
 * all.</p>
 *
 * <p><b>The analysis injected the taint too late.</b>  The key tells
 * the checker which class field a source call tainted; the checker
 * then puts that field into the reading function's tainted set.  That
 * injection ran after the intra-function propagation had finished, so
 * when the sink argument was the field itself the finding still fired
 * - the injected variable was the argument - but when the argument was
 * derived from the field, the derivation had already been walked and
 * the temporary stayed clean.</p>
 *
 * <p>The gauges are the point.  A field nobody tainted must stay
 * quiet, a sink that does not read the field must stay quiet, and a
 * destructor with no tainted source behind it must stay quiet.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R288ClassFieldDerivedSinkCases {

    private R288ClassFieldDerivedSinkCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern void *fopen(const char *path, const char *mode);\n"
            + "extern char *strcpy(char *d, const char *s);\n";

    /**
     * The shape of the corpus: the class is declared in a header the
     * parser never sees - the runner has no include paths - so the
     * out-of-line member definitions are all the parser has.
     */
    private static final String CLASS_HEADER = "#include \"cls.h\"\nnamespace N {\n";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the sink argument is a conversion of the field ──────────
        // The constructor writes the field and reads the source into it;
        // the destructor sinks a cast of the field.
        out.add(MiniCase.builder("c36-r288-derived-field-sink-report", "CWE-36",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into fopen")
                .source(HEAD
                        + CLASS_HEADER
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "C::~C() { fopen((char *)data, \"wb+\"); }\n"
                        + "}\n")
                .build());

        // The same shape, but the sink is a regular member function
        // rather than the destructor.  R450 links the
        // constructor/destructor PAIR only: the class-field key is
        // stamped by the constructor's first Assign and by the
        // destructor's operand sweep, and a regular member function
        // gets neither - so the field read there carries no key and
        // the finding does not fire.  Pinned here so the gap is
        // visible rather than accidental; the Juliet corpus puts the
        // sink in the destructor, so nothing in the corpus depends on
        // it yet.
        out.add(MiniCase.builder("c36-r288-member-function-not-modelled-quiet", "CWE-36",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + CLASS_HEADER
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "void C::sink() { fopen((char *)data, \"wb+\"); }\n"
                        + "}\n")
                .build());

        // ── B: the gauges ─────────────────────────────────────────────
        // The field holds a fixed string, so the sink is not a finding.
        out.add(MiniCase.builder("c36-r288-derived-field-clean-field-quiet", "CWE-36",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + CLASS_HEADER
                        + "C::C(char * d) { data = d; strcpy(data, \"fixed\"); }\n"
                        + "C::~C() { fopen((char *)data, \"wb+\"); }\n"
                        + "}\n")
                .build());

        // The field is tainted, but the sink does not read it.
        out.add(MiniCase.builder("c36-r288-derived-field-unrelated-sink-quiet", "CWE-36",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + CLASS_HEADER
                        + "C::C(char * d) { data = d; read(0, data, 64); }\n"
                        + "C::~C() { fopen(\"safe.txt\", \"wb+\"); }\n"
                        + "}\n")
                .build());

        return out;
    }
}
