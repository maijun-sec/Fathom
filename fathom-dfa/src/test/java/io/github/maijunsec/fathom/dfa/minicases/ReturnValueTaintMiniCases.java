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
 * The taint that comes back through a return value, and the taint that
 * survives a copy.
 *
 * <p>Both shapes used to be invisible to the engine, and both were
 * invisible for the same reason: the taint set is a set of
 * <em>variables</em>, and neither "the value a callee handed back" nor
 * "the buffer a copy wrote into" is a variable the sink's argument is
 * looked up under.</p>
 *
 * <p>The return-value cases ask two different questions, and the summary
 * of a function's return value keeps them apart.  "Which of my arguments
 * reach the result" is a question about the call site: the answer is the
 * caller's own taint, position by position.  "Can the result carry taint
 * the caller cannot narrow" is a question about the callee: the answer
 * does not depend on what the caller passed, so it holds at every call
 * site.  The case that has to stay quiet - a callee that returns a
 * constant, a callee that returns a fresh buffer - is the case that
 * separates the two questions from each other.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine.</p>
 */
public final class ReturnValueTaintMiniCases {

    private ReturnValueTaintMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "extern char *strcpy(char *d, const char *s);\n"
            + "extern void *malloc(unsigned long n);\n";

    /** The taint cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── the callee hands its parameter back ──────────────────────
        out.add(MiniCase.builder("c78-ret-param-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *id(char *p) { return p; }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "system(id(buf)); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-param-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *id(char *p) { return p; }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "char *r = id(buf); system(r); }\n")
                .build());

        // ── the callee reads the source itself ───────────────────────
        out.add(MiniCase.builder("c78-ret-source-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { system(pick()); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-source-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { char *r = pick(); system(r); }\n")
                .build());

        // ── the callee returns something of its own ──────────────────
        // The taint of the return value does not come from the caller,
        // so the caller's argument does not matter: the finding is the
        // same at every call site.
        out.add(MiniCase.builder("c78-ret-fresh-buffer-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char *fresh(void) { return (char *)malloc(64); }\n"
                        + "void f(void) { char *r = fresh(); system(r); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-constant-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char *fixed(void) { char buf[64]; read(0, buf, 64); "
                        + "return \"ls\"; }\n"
                        + "void f(void) { char *r = fixed(); system(r); }\n")
                .build());

        // ── more than one frame ──────────────────────────────────────
        out.add(MiniCase.builder("c78-ret-two-frames-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "static char *wrap(void) { return pick(); }\n"
                        + "void f(void) { system(wrap()); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-three-frames-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "static char *w2(void) { return pick(); }\n"
                        + "static char *w3(void) { return w2(); }\n"
                        + "void f(void) { system(w3()); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-six-frames-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "static char *w2(void) { return pick(); }\n"
                        + "static char *w3(void) { return w2(); }\n"
                        + "static char *w4(void) { return w3(); }\n"
                        + "static char *w5(void) { return w4(); }\n"
                        + "static char *w6(void) { return w5(); }\n"
                        + "void f(void) { system(w6()); }\n")
                .build());

        // ── which of the arguments the taint comes through ──────────
        // The callee hands back its second parameter.  The taint of the
        // second one comes back; the taint of the first one does not,
        // because the first one never reaches the result.
        out.add(MiniCase.builder("c78-ret-second-param-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *second(char *a, char *b) { return b; }\n"
                        + "void f(void) { char buf[64]; char other[64]; "
                        + "read(0, buf, 64); system(second(other, buf)); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-second-param-wrong-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char *second(char *a, char *b) { return b; }\n"
                        + "void f(void) { char buf[64]; char other[64]; "
                        + "read(0, buf, 64); system(second(buf, other)); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-second-param-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *second(char *a, char *b) { return b; }\n"
                        + "void f(void) { char buf[64]; char other[64]; "
                        + "read(0, buf, 64); char *r = second(other, buf); "
                        + "system(r); }\n")
                .build());

        // ── the value that comes back is copied on ───────────────────
        out.add(MiniCase.builder("c78-ret-copied-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { char copy[64]; char *r = pick(); "
                        + "strcpy(copy, r); system(copy); }\n")
                .build());

        out.add(MiniCase.builder("c78-ret-copied-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { char copy[64]; char *r = pick(); "
                        + "strcpy(copy, r); char *q = copy; system(q); }\n")
                .build());

        // ── the taint survives a plain copy ──────────────────────────
        out.add(MiniCase.builder("c78-copy-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "void f(void) { char buf[64]; char copy[64]; "
                        + "read(0, buf, 64); strcpy(copy, buf); "
                        + "char *q = copy; system(q); }\n")
                .build());

        // ── across files ─────────────────────────────────────────────
        // The callee sits in another translation unit.  The summary is
        // computed on demand, so the file the callee is in does not
        // matter.
        out.add(MiniCase.builder("c78-ret-xtu-callee-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "system(id(buf)); }\n")
                .file("helper.c",
                        "static char *id(char *p) { return p; }\n")
                .build());

        // The source sits in another translation unit, and the caller
        // declares the callee.  Without the declaration the front end
        // drops the call itself, so there is nothing to analyse - that
        // is a fact about the IR, not about the taint.
        out.add(MiniCase.builder("c78-ret-xtu-source-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("main.c",
                        HEAD
                        + "extern char *pick(void);\n"
                        + "void f(void) { system(pick()); }\n")
                .file("helper.c",
                        "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n")
                .build());

        return out;
    }
}
