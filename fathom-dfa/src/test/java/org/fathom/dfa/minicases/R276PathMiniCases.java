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

import org.fathom.dfa.analyze.TaintChecker;
import org.fathom.dfa.context.AnalysisConfig;

/**
 * R276: the new wave of cases - the shapes the round opened up.
 *
 * <p>Four shapes were closed this round, and each of them comes with
 * the gauge that says the rules did not go too far:</p>
 *
 * <ul>
 *   <li>the write to a <em>nested</em> field, and to a field of an
 *       array element - the front end used to drop the write, so the
 *       value never reached the sink;</li>
 *   <li>the <em>two-dimensional</em> array - the type lost a
 *       dimension, and the element could not be told apart from its
 *       neighbours;</li>
 *   <li>the <em>indirect call through a helper</em> - the callee
 *       holds the function pointer as a formal parameter and cannot
 *       see what it names;</li>
 *   <li>the <em>function-pointer parameter</em> - the front end lost
 *       the name of the parameter, so the parameter list and the body
 *       never met.</li>
 * </ul>
 *
 * <p>The gauges are the point: the other field of the same struct, the
 * other element of the same array, another row of the same
 * two-dimensional array, another element of the same row, the clean
 * call of the same helper - all of them have to stay clean, and they
 * are pinned here so that a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R276PathMiniCases {

    private R276PathMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── a nested field ─────────────────────────────────────────
        out.add(MiniCase.builder("c78-r276-nested-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.in.text); }\n")
                .build());

        // The other field of the outer struct stays clean: the taint
        // belongs to the field that was written.
        out.add(MiniCase.builder("c78-r276-nested-field-other-outer-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; char *other; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.other); }\n")
                .build());

        // The other field of the inner struct stays clean.
        out.add(MiniCase.builder("c78-r276-nested-field-other-inner-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct inner { char *text; char *other; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; o.in.other = \"x\"; "
                        + "system(o.in.other); }\n")
                .build());

        // The struct sits behind a pointer.
        out.add(MiniCase.builder("c78-r276-nested-field-through-pointer-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "struct outer *op = &o; read(0, buf, 64); "
                        + "op->in.text = buf; system(op->in.text); }\n")
                .build());

        // The write is in a loop.
        out.add(MiniCase.builder("c78-r276-nested-field-in-a-loop-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; int i; "
                        + "read(0, buf, 64); for (i = 0; i < 2; i++) { "
                        + "o.in.text = buf; } system(o.in.text); }\n")
                .build());

        // Three levels of nesting.
        out.add(MiniCase.builder("c78-r276-three-level-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct l3 { char *text; };\n"
                        + "struct l2 { struct l3 c; };\n"
                        + "struct l1 { struct l2 b; };\n"
                        + "void f(void) { char buf[64]; struct l1 o; "
                        + "read(0, buf, 64); o.b.c.text = buf; system(o.b.c.text); }\n")
                .build());

        // ── an array of structs ─────────────────────────────────────
        out.add(MiniCase.builder("c78-r276-array-of-structs-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "read(0, buf, 64); boxes[0].text = buf; "
                        + "system(boxes[0].text); }\n")
                .build());

        // The other element of the same array stays clean.
        out.add(MiniCase.builder("c78-r276-array-of-structs-other-element-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "read(0, buf, 64); boxes[0].text = buf; "
                        + "boxes[1].text = \"x\"; system(boxes[1].text); }\n")
                .build());

        // The other field of the same element stays clean.
        out.add(MiniCase.builder("c78-r276-array-of-structs-other-field-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *text; char *other; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "read(0, buf, 64); boxes[0].text = buf; "
                        + "boxes[0].other = \"x\"; system(boxes[0].other); }\n")
                .build());

        // The write is in a loop.
        out.add(MiniCase.builder("c78-r276-array-of-structs-in-a-loop-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; int i; "
                        + "read(0, buf, 64); for (i = 0; i < 2; i++) { "
                        + "boxes[0].text = buf; } system(boxes[0].text); }\n")
                .build());

        // The index is a variable.
        out.add(MiniCase.builder("c78-r276-array-of-structs-variable-index-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; int i = 0; "
                        + "read(0, buf, 64); boxes[i].text = buf; "
                        + "system(boxes[i].text); }\n")
                .build());

        // ── a two-dimensional array ─────────────────────────────────
        out.add(MiniCase.builder("c78-r276-2d-char-array-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char slot[4][64]; "
                        + "read(0, slot[1], 64); system(slot[1]); }\n")
                .build());

        // Another row of the same array stays clean.
        out.add(MiniCase.builder("c78-r276-2d-char-array-other-row-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char slot[4][64]; "
                        + "read(0, slot[1], 64); system(slot[2]); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-2d-pointer-array-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char *slot[4][4]; char buf[64]; "
                        + "read(0, buf, 64); slot[1][0] = buf; "
                        + "system(slot[1][0]); }\n")
                .build());

        // Another element of the same row stays clean.
        out.add(MiniCase.builder("c78-r276-2d-pointer-array-other-element-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char *slot[4][4]; char buf[64]; "
                        + "read(0, buf, 64); slot[1][0] = buf; "
                        + "system(slot[1][1]); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-two-array-levels-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *row[4]; "
                        + "char *arr[4][4]; read(0, buf, 64); row[0] = buf; "
                        + "arr[0][0] = row[0]; system(arr[0][0]); }\n")
                .build());

        // Another element of the same row stays clean.
        out.add(MiniCase.builder("c78-r276-two-array-levels-other-element-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *row[4]; "
                        + "char *arr[4][4]; read(0, buf, 64); row[0] = buf; "
                        + "arr[0][0] = row[0]; system(arr[0][1]); }\n")
                .build());

        // ── a function pointer through a helper ─────────────────────
        out.add(MiniCase.builder("c78-r276-funcptr-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .build());

        // The clean call of the same helper stays clean.
        out.add(MiniCase.builder("c78-r276-funcptr-helper-clean-call-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char clean[64]; void (*fp)(char *) = run; "
                        + "call(fp, clean); }\n")
                .build());

        // Two callers of the same helper: only the tainted one is a
        // finding.
        out.add(MiniCase.builder("c78-r276-funcptr-helper-two-callers-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; char clean[64]; "
                        + "void (*fp)(char *) = run; read(0, buf, 64); "
                        + "call(fp, clean); call(fp, buf); }\n")
                .build());

        // Two callers, both clean.
        out.add(MiniCase.builder("c78-r276-funcptr-helper-two-clean-callers-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char clean[64]; void (*fp)(char *) = run; "
                        + "call(fp, clean); call(fp, clean); }\n")
                .build());

        // The pointer is copied to a local before the call.
        out.add(MiniCase.builder("c78-r276-funcptr-helper-local-copy-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { "
                        + "void (*local)(char *) = fp; local(v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .build());

        // ── across files ─────────────────────────────────────────────
        out.add(MiniCase.builder("c78-r276-xtu-funcptr-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .file("helper.c",
                        "extern int system(const char *cmd);\n"
                        + "void call(void (*fp)(char *), char *v) { fp(v); }\n")
                .build());

        // The struct type lives in the other file.
        out.add(MiniCase.builder("c78-r276-xtu-nested-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.in.text); }\n")
                .file("types.c",
                        "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n")
                .build());

        // ── multi-level pointers ─────────────────────────────────────
        out.add(MiniCase.builder("c78-r276-pointer-to-pointer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p; char **pp; "
                        + "read(0, buf, 64); p = buf; pp = &p; system(*pp); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-pointer-to-struct-field-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "struct box *bp = &b; read(0, buf, 64); "
                        + "bp->text = buf; system(bp->text); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-three-level-pointer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p; char **pp; "
                        + "char ***ppp; read(0, buf, 64); p = buf; pp = &p; "
                        + "ppp = &pp; system(**ppp); }\n")
                .build());

        // Another slot of the same shape stays clean.
        out.add(MiniCase.builder("c78-r276-three-level-pointer-other-slot-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p; char *q; "
                        + "char **pp; char **qq; read(0, buf, 64); p = buf; "
                        + "q = \"x\"; pp = &p; qq = &q; system(*qq); }\n")
                .build());

        // ── the mixed shapes ─────────────────────────────────────────
        out.add(MiniCase.builder("c78-r276-array-of-nested-structs-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer boxes[2]; "
                        + "read(0, buf, 64); boxes[0].in.text = buf; "
                        + "system(boxes[0].in.text); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-funcptr-takes-a-2d-row-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *row) { system(row); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char slot[4][64]; void (*fp)(char *) = run; "
                        + "read(0, slot[1], 64); call(fp, slot[1]); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-deep-chain-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "void (*fp)(char *) = run; read(0, buf, 64); "
                        + "boxes[0].text = buf; call(fp, boxes[0].text); }\n")
                .build());

        // ── the gaps that are left ──────────────────────────────────
        // Two helpers in a row: the outer helper forwards to the inner
        // one, and neither of them reaches a sink on its own - so the
        // chain of exposures stops at the inner helper.
        out.add(MiniCase.builder("c78-r276-funcptr-two-helpers-report", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void inner(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void outer(void (*fp)(char *), char *v) { inner(fp, v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); outer(fp, buf); }\n")
                .build());

        // The source is in the other file and fills the row; the read
        // is here.  What is missing is not the file boundary: the
        // callee writes through its parameter, and the caller's actual
        // argument does not see it.  The single-file shape of the same
        // thing (c78-r275-array-element-from-callee-report) is a gap
        // as well.
        out.add(MiniCase.builder("c78-r276-xtu-2d-row-source-report", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("main.c",
                        "extern int system(const char *cmd);\n"
                        + "void f(void) { char slot[4][64]; load(slot[1]); "
                        + "system(slot[1]); }\n")
                .file("reader.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "void load(char *row) { read(0, row, 64); }\n")
                .build());

        // The struct comes back from a callee: the summary of the
        // return value does not carry the field-level taint.
        out.add(MiniCase.builder("c78-r276-xtu-struct-from-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("main.c",
                        HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b = mk(buf); system(b.text); }\n")
                .file("maker.c",
                        "struct box { char *text; };\n"
                        + "struct box mk(char *p) { struct box b; b.text = p; "
                        + "return b; }\n")
                .build());

        // ── the domain-sensitive shapes ──────────────────────────────
        AnalysisConfig k2 = AnalysisConfig.builder().k(2).build();
        AnalysisConfig k2alias = AnalysisConfig.builder().k(2)
                .contextSensitiveAlias(true).build();

        out.add(MiniCase.builder("c78-r276-k2-funcptr-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-funcptr-helper-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .config(k2)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char clean[64]; void (*fp)(char *) = run; "
                        + "call(fp, clean); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-funcptr-helper-two-callers-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; char clean[64]; "
                        + "void (*fp)(char *) = run; read(0, buf, 64); "
                        + "call(fp, clean); call(fp, buf); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-nested-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.in.text); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-alias-nested-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2alias)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.in.text); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-alias-2d-row-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2alias)
                .source(HEAD
                        + "void f(void) { char slot[4][64]; "
                        + "read(0, slot[1], 64); system(slot[1]); }\n")
                .build());

        out.add(MiniCase.builder("c78-r276-k2-array-of-structs-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .config(k2)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "read(0, buf, 64); boxes[0].text = buf; "
                        + "system(boxes[0].text); }\n")
                .build());

        return out;
    }
}
