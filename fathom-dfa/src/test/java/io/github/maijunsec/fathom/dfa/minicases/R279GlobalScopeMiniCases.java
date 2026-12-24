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
 * R279: the taint that travels through a file-scope variable.
 *
 * <p>R422 carried a taint across a file-scope variable, but it found
 * the variable by a name heuristic - a name of at least 25 characters
 * that contains an underscore.  The heuristic was a stand-in for a
 * question the IR can answer: the TAC records the file-scope variable
 * of every unit, and a declaration in a unit that does not define the
 * variable is recorded as well, so the table answers on both sides of
 * a flow that crosses a file boundary.</p>
 *
 * <p>A name alone is not an object, so the key is the scope of the
 * variable together with its name: a variable with internal linkage
 * ({@code static}) is one object per unit, one with external linkage
 * is one object for the whole program.  The cases below pin both
 * directions of that: the taint crosses a unit boundary for an
 * external variable, and it does <em>not</em> cross for two units'
 * statics of the same name.</p>
 *
 * <p>The gauges are the point.  A global nobody writes, a global that
 * holds a literal, a local that shadows a tainted global and the good
 * half of a Juliet family all have to stay clean, and they are pinned
 * here so that a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R279GlobalScopeMiniCases {

    private R279GlobalScopeMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "extern char *strcpy(char *d, const char *s);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the taint crosses the function boundary ─────────────────
        // The source fills the global and the sink reads it, in
        // another function.  The name is short: the old heuristic
        // wanted at least 25 characters.
        out.add(MiniCase.builder("c78-r279-global-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { read(0, shared, 64); run_cmd(); }\n")
                .build());

        // The same shape with a long name: the shape the old heuristic
        // did see.
        out.add(MiniCase.builder("c78-r279-global-long-name-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char CWE78_R279_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { "
                        + "system(CWE78_R279_probe_shared_buffer_name); }\n"
                        + "void f(void) { read(0, CWE78_R279_probe_shared_buffer_name, 64); "
                        + "run_cmd(); }\n")
                .build());

        // The writer copies the tainted local into the global.
        out.add(MiniCase.builder("c78-r279-global-propagator-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "strcpy(shared, buf); run_cmd(); }\n")
                .build());

        // The reader copies the global into a local of its own first.
        out.add(MiniCase.builder("c78-r279-global-reader-copies-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { char local[64]; "
                        + "strcpy(local, shared); system(local); }\n"
                        + "void f(void) { read(0, shared, 64); run_cmd(); }\n")
                .build());

        // The reader assigns the global into a local of its own first.
        out.add(MiniCase.builder("c78-r279-global-reader-assigns-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { char *local = shared; "
                        + "system(local); }\n"
                        + "void f(void) { read(0, shared, 64); run_cmd(); }\n")
                .build());

        // The sink reads the global in the same function that fills it.
        out.add(MiniCase.builder("c78-r279-global-same-function-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "void f(void) { read(0, shared, 64); system(shared); }\n")
                .build());

        // ── B: the gauges ──────────────────────────────────────────────
        // Nobody writes the global: it holds nothing the caller did
        // not put there.
        out.add(MiniCase.builder("c78-r279-global-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { run_cmd(); }\n")
                .build());

        // The writer stores a literal: a literal holds nothing a
        // source put there.
        out.add(MiniCase.builder("c78-r279-global-literal-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char *shared;\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "shared = \"ls\"; run_cmd(); }\n")
                .build());

        // A local that shadows a tainted global is the local's own
        // storage, and the local is clean.
        out.add(MiniCase.builder("c78-r279-global-shadow-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "static void writer(void) { read(0, shared, 64); }\n"
                        + "void f(void) { char shared[64]; system(shared); }\n")
                .build());

        // The same shadowing local, filled by the source: that is a
        // finding of its own, and it is not the global's taint.
        out.add(MiniCase.builder("c78-r279-global-shadow-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char shared[64];\n"
                        + "void f(void) { char shared[64]; read(0, shared, 64); "
                        + "system(shared); }\n")
                .build());

        // ── C: two units ───────────────────────────────────────────────
        // A variable with external linkage is one object for the whole
        // program, so the taint crosses the file boundary.
        out.add(MiniCase.builder("c78-r279-global-xtu-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("shared.c",
                        HEAD
                        + "char shared[64];\n"
                        + "void load(void) { read(0, shared, 64); }\n")
                .file("main.c",
                        HEAD
                        + "extern char shared[64];\n"
                        + "extern void load(void);\n"
                        + "void f(void) { load(); system(shared); }\n")
                .build());

        // Two units' statics of the same name are two objects, so the
        // taint of one does not reach the other.
        out.add(MiniCase.builder("c78-r279-global-xtu-static-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("shared.c",
                        HEAD
                        + "static char shared[64];\n"
                        + "void load(void) { read(0, shared, 64); }\n")
                .file("main.c",
                        HEAD
                        + "static char shared[64];\n"
                        + "extern void load(void);\n"
                        + "void f(void) { load(); system(shared); }\n")
                .build());

        // ── D: the Juliet CWE-78 _45 shape ─────────────────────────────
        // The data of the family: the bad function fills the global and
        // the sink function reads it.
        out.add(MiniCase.builder("c78-r279-global-juliet45-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char *CWE78_R279_probe_45_badData;\n"
                        + "static void badSink(void) { char *data = "
                        + "CWE78_R279_probe_45_badData; system(data); }\n"
                        + "void CWE78_R279_probe_45_bad(void) { char *data; "
                        + "char dataBuffer[100] = \"ls \"; data = dataBuffer; "
                        + "read(0, data, 64); CWE78_R279_probe_45_badData = data; "
                        + "badSink(); }\n")
                .build());

        // The good half of the family: the global holds a fixed string,
        // so the sink is not a finding.
        out.add(MiniCase.builder("c78-r279-global-juliet45-good-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static char *CWE78_R279_probe_45_goodG2BData;\n"
                        + "static void goodG2BSink(void) { char *data = "
                        + "CWE78_R279_probe_45_goodG2BData; system(data); }\n"
                        + "void CWE78_R279_probe_45_goodG2B(void) { char *data = \"ls\"; "
                        + "CWE78_R279_probe_45_goodG2BData = data; goodG2BSink(); }\n")
                .build());

        return out;
    }
}
