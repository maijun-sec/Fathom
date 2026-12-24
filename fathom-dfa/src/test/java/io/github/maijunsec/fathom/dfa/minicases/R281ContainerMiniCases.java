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
 * R281: the taint that travels through a C++ container.
 *
 * <p>A C++ container keeps its elements on the heap, so the TAC does not
 * show them.  {@code v.push_back(x)} is a call through a member the IR
 * could not name, and {@code list.back()} is another one; the element
 * the value sits in had no name in the IR at all, so the cross-function
 * summary had nothing to say about it and the flow died at the call.</p>
 *
 * <p>That is the shape the Juliet "72" / "73" / "74" flow variants use -
 * a {@code vector} / {@code list} / {@code map} filled in one unit and
 * read in another - and it is the largest group of misses left in the
 * CWE-78 corpus.  The member's name now reaches the analyzer, so the
 * elements a container is filled with can be tracked the way the array
 * elements already were.</p>
 *
 * <p>The gauges are the point.  An element the container was not filled
 * with says nothing about the one it was, and the element {@code back()}
 * reads is the last one, not the first - so both of those are pinned here
 * as well, and a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R281ContainerMiniCases {

    private R281ContainerMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "#include <vector>\n"
            + "#include <list>\n"
            + "using namespace std;\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the last element of the container ─────────────────────
        // The caller fills the container, the callee reads its last
        // element and feeds it to the sink.
        out.add(MiniCase.builder("c78-r281-vector-back-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.push_back(buf); put(v); }\n")
                .build());

        // The container holds a value nobody tainted.
        out.add(MiniCase.builder("c78-r281-vector-back-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; vector<char *> v; "
                        + "v.push_back(buf); put(v); }\n")
                .build());

        // The tainted value is the one the container was filled with
        // LAST, so `back()` reads it.
        out.add(MiniCase.builder("c78-r281-vector-back-last-tainted-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; char other[8]; "
                        + "read(0, buf, 64); vector<char *> v; "
                        + "v.push_back(other); v.push_back(buf); put(v); }\n")
                .build());

        // The gauge of the last element: the tainted value is the FIRST
        // one, and `back()` reads the last, which nobody tainted.
        out.add(MiniCase.builder("c78-r281-vector-back-last-clean-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; char other[8]; "
                        + "read(0, buf, 64); vector<char *> v; "
                        + "v.push_back(buf); v.push_back(other); put(v); }\n")
                .build());

        // ── B: one element of the container ──────────────────────────
        // The callee reads element 0, which is the one that was filled.
        out.add(MiniCase.builder("c78-r281-vector-index0-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[0]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.push_back(buf); put(v); }\n")
                .build());

        // The gauge of the index: the tainted value is the SECOND one,
        // and the callee reads the first.
        out.add(MiniCase.builder("c78-r281-vector-other-index-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[0]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; char other[8]; "
                        + "read(0, buf, 64); vector<char *> v; "
                        + "v.push_back(other); v.push_back(buf); put(v); }\n")
                .build());

        // The other element: the tainted value is the second one and the
        // callee reads the second.
        out.add(MiniCase.builder("c78-r281-vector-index1-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[1]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; char other[8]; "
                        + "read(0, buf, 64); vector<char *> v; "
                        + "v.push_back(other); v.push_back(buf); put(v); }\n")
                .build());

        // ── C: the list ──────────────────────────────────────────────
        out.add(MiniCase.builder("c78-r281-list-back-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(list<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "list<char *> v; v.push_back(buf); put(v); }\n")
                .build());

        out.add(MiniCase.builder("c78-r281-list-back-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void put(list<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; list<char *> v; "
                        + "v.push_back(buf); put(v); }\n")
                .build());

        // ── D: a member that is not a container's ────────────────────
        // A member function that is not one of the container's own puts
        // nothing into the container, so the callee reads a value nobody
        // tainted.
        out.add(MiniCase.builder("c78-r281-other-member-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "struct Holder { char *keep; void store(char *v); };\n"
                        + "static void put(Holder &h) { system(h.keep); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "Holder h; h.store(buf); put(h); }\n")
                .build());

        // ── E: the same function ─────────────────────────────────────
        // No call boundary: the container is filled and read in one
        // function.
        out.add(MiniCase.builder("c78-r281-same-file-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.push_back(buf); "
                        + "char *d = v.back(); system(d); }\n")
                .build());

        // ── F: where the value goes in ───────────────────────────────
        // `insert` at the end: the value is the next element.
        out.add(MiniCase.builder("c78-r281-insert-end-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[0]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.insert(v.end(), 1, buf); put(v); }\n")
                .build());

        // `insert` at the front: the value is the first element.
        out.add(MiniCase.builder("c78-r281-insert-begin-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[0]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.insert(v.begin(), buf); put(v); }\n")
                .build());

        // The gauge of the position: the value went to the front, and
        // the callee reads the second element.
        out.add(MiniCase.builder("c78-r281-insert-begin-other-index-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v[1]; "
                        + "system(d); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.insert(v.begin(), buf); put(v); }\n")
                .build());

        // The container arrived as a parameter, so the element the value
        // goes into has no known index - and the callee reads the last
        // element, which may be it.
        out.add(MiniCase.builder("c78-r281-container-param-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void g(vector<char *> &v) { char buf[64]; "
                        + "read(0, buf, 64); v.push_back(buf); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.push_back(buf); g(v); put(v); }\n")
                .build());

        // ── G: the Juliet 72 / 73 / 74 shapes ───────────────────────
        // The vector half: the container is filled with the tainted
        // value three times and the sink reads the third element.
        out.add(MiniCase.builder("c78-r281-juliet72-vector-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void badSink(vector<char *> &v) { char *d = v[2]; "
                        + "system(d); }\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); badSink(v); }\n")
                .build());

        // The same shape across a file boundary: the caller in one unit,
        // the sink in another.
        out.add(MiniCase.builder("c78-r281-juliet72-vector-xtu-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("caller.cpp", HEAD
                        + "void badSink(vector<char *> &v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(vector<char *> &v) { char *d = v[2]; "
                        + "system(d); }\n")
                .build());

        // The good half of the family: the container holds a fixed
        // string, so the sink is not a finding.
        out.add(MiniCase.builder("c78-r281-juliet72-vector-good-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void goodG2BSink(vector<char *> &v) { char *d = v[2]; "
                        + "system(d); }\n"
                        + "void goodG2B(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); goodG2BSink(v); }\n")
                .build());

        // The list half: the container is filled three times and the
        // sink reads its last element.
        out.add(MiniCase.builder("c78-r281-juliet73-list-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void badSink(list<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); list<char *> v; "
                        + "v.push_back(data); v.push_back(data); v.push_back(data); "
                        + "badSink(v); }\n")
                .build());

        // The good half of the list family.
        out.add(MiniCase.builder("c78-r281-juliet73-list-good-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void goodG2BSink(list<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void goodG2B(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; list<char *> v; "
                        + "v.push_back(data); v.push_back(data); v.push_back(data); "
                        + "goodG2BSink(v); }\n")
                .build());

        // The map half: the container is keyed, and the sink reads the
        // entry with the key 2.
        out.add(MiniCase.builder("c78-r281-juliet74-map-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "static void badSink(map<int, char *> &m) { char *d = m[2]; "
                        + "system(d); }\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); map<int, char *> m; "
                        + "m[0] = data; m[1] = data; m[2] = data; badSink(m); }\n")
                .build());

        // The good half of the map family.
        out.add(MiniCase.builder("c78-r281-juliet74-map-good-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("mini.cpp", HEAD
                        + "static void goodG2BSink(map<int, char *> &m) { char *d = m[2]; "
                        + "system(d); }\n"
                        + "void goodG2B(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; map<int, char *> m; "
                        + "m[0] = data; m[1] = data; m[2] = data; goodG2BSink(m); }\n")
                .build());

        // ── H: what is still open ────────────────────────────────────
        // The container is filled by a CALLEE, so the value the caller
        // hands over is not the one the callee put in, and the taint
        // does not travel back out of the callee.
        out.add(MiniCase.builder("c78-r281-append-in-callee-gap", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("mini.cpp", HEAD
                        + "static void put(vector<char *> &v) { char *d = v.back(); "
                        + "system(d); }\n"
                        + "void g(vector<char *> &v) { char buf[64]; "
                        + "read(0, buf, 64); v.push_back(buf); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "vector<char *> v; v.push_back(buf); g(v); }\n")
                .build());

        // ── M: the other lowering of a member call ───────────────────
        // The TAC has two shapes for a C++ member call.  The default
        // keeps the member read and calls through it; the R88A-1 shape
        // keeps the method name as the callee and records the object as
        // the receiver, and no member read survives.  The corpus driver
        // lowers the family buckets the second way, so an analysis that
        // only reads the first shape finds nothing on the corpus - and a
        // suite that only asks the first shape cannot tell the
        // difference.
        //
        // The shapes below are the corpus ones: the container is passed
        // BY VALUE, the sink is in another file, and the values are the
        // measured verdicts.
        out.add(MiniCase.builder("c78-r281-membername-vector-report", "CWE-78",
                        TaintChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("caller.cpp", HEAD
                        + "void badSink(vector<char *> v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(vector<char *> v) { char *d = v[2]; "
                        + "system(d); }\n")
                .build());

        out.add(MiniCase.builder("c78-r281-membername-list-report", "CWE-78",
                        TaintChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("caller.cpp", HEAD
                        + "void badSink(list<char *> v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); list<char *> v; "
                        + "v.push_back(data); v.push_back(data); v.push_back(data); "
                        + "badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(list<char *> v) { char *d = v.back(); "
                        + "system(d); }\n")
                .build());

        out.add(MiniCase.builder("c78-r281-membername-map-report", "CWE-78",
                        TaintChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("caller.cpp", HEAD
                        + "void badSink(map<int, char *> m);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); map<int, char *> m; "
                        + "m[0] = data; m[1] = data; m[2] = data; badSink(m); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(map<int, char *> m) { char *d = m[2]; "
                        + "system(d); }\n")
                .build());

        // The gauges of this lowering: nobody tainted anything, and the
        // tainted value sits in another slot than the one the sink reads.
        out.add(MiniCase.builder("c78-r281-membername-vector-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .memberCallName()
                .expect(0)
                .file("caller.cpp", HEAD
                        + "void badSink(vector<char *> v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(vector<char *> v) { char *d = v[2]; "
                        + "system(d); }\n")
                .build());

        out.add(MiniCase.builder("c78-r281-membername-vector-other-index-quiet",
                        "CWE-78", TaintChecker.class)
                .memberCallName()
                .expect(0)
                .file("caller.cpp", HEAD
                        + "void badSink(vector<char *> v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); char other[8]; "
                        + "vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, other); "
                        + "v.insert(v.end(), 1, other); badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(vector<char *> v) { char *d = v[2]; "
                        + "system(d); }\n")
                .build());

        out.add(MiniCase.builder("c78-r281-membername-list-first-append-quiet",
                        "CWE-78", TaintChecker.class)
                .memberCallName()
                .expect(0)
                .file("caller.cpp", HEAD
                        + "void badSink(list<char *> v);\n"
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); char other[8]; "
                        + "list<char *> v; "
                        + "v.push_back(data); v.push_back(other); v.push_back(other); "
                        + "badSink(v); }\n")
                .file("sink.cpp", HEAD
                        + "void badSink(list<char *> v) { char *d = v.back(); "
                        + "system(d); }\n")
                .build());

        // The same file: the container is filled and read in one function.
        out.add(MiniCase.builder("c78-r281-membername-vector-samefile-report",
                        "CWE-78", TaintChecker.class)
                .memberCallName()
                .expect(1)
                .message(MSG)
                .file("mini.cpp", HEAD
                        + "void bad(void) { char *data; char buf[100] = \"ls \"; "
                        + "data = buf; read(0, data, 64); vector<char *> v; "
                        + "v.insert(v.end(), 1, data); v.insert(v.end(), 1, data); "
                        + "v.insert(v.end(), 1, data); char *d = v[2]; system(d); }\n")
                .build());

        return out;
    }
}
