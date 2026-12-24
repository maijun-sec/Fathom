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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R297: a pointer that travels inside a standard-library container
 * (CWE-762 / CWE-590).
 *
 * <p>R295 taught the allocation-kind view to follow a pointer that
 * travels inside a container the program itself defines - an array, an
 * aggregate.  A standard-library container is a different thing: the TAC
 * cannot name its type, its element is read with a pointer arithmetic
 * step, and the pointer enters it through a <em>member call</em> rather
 * than a store.  So the caller's side of the flow was empty: the kind
 * of the pointer was known to the caller and to nobody else.</p>
 *
 * <p>What these cases pin down:</p>
 *
 * <ul>
 *   <li><b>cross-procedure</b> - the caller puts the pointer into the
 *       container and the callee reads it back out of its own parameter
 *       and releases it ({@code c762-r297-container-malloc-delete-array-
 *       report});</li>
 *   <li><b>cross-TU</b> - the two halves sit in different translation
 *       units ({@code c762-r297-container-xtu-report});</li>
 *   <li><b>domain sensitivity</b> - one sink, two callers: two callers
 *       that agree are still caught
 *       ({@code ...-domain-two-callers-agree-report}), two callers that
 *       are both right stay silent
 *       ({@code ...-domain-two-callers-correct-quiet}), and two callers
 *       that disagree are caught - the mismatched one is a real bug
 *       ({@code ...-domain-two-callers-disagree-report});</li>
 *   <li><b>the element has to be the same one</b> - a caller that
 *       filled element 0 and a callee that reads element 1 do not meet
 *       ({@code c762-r297-container-other-element-quiet}), and two
 *       appends of different allocators are told apart by their element
 *       ({@code ...-first-element-quiet} /
 *       {@code ...-second-element-report});</li>
 *   <li><b>points-to</b> - the pointer the callee releases is the one
 *       the container holds, not the container itself.</li>
 * </ul>
 */
public final class R297ContainerElementCases {

    private R297ContainerElementCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n"
            + "#include <vector>\n"
            + "using namespace std;\n";

    /** The message a mismatched release carries. */
    private static final String MSG_MALLOC =
            "delete/delete[] called on non-heap (malloc/calloc) pointer";

    /** The declarations the list cases share. */
    private static final String LIST_HEAD =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n"
            + "#include <list>\n"
            + "using namespace std;\n";

    /** The declarations the map cases share. */
    private static final String MAP_HEAD =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n"
            + "#include <map>\n"
            + "using namespace std;\n";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the pointer goes into the container in one function and
        //    comes out of it in another.
        out.add(MiniCase.builder("c762-r297-container-malloc-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r297-container-malloc-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  free(d);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder(
                        "c762-r297-container-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = new char[10];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r297-container-new-array-delete-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete (no []) called on new[] allocation")
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = new char[10];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete d;\n"
                        + "}\n")
                .build());

        // -- B: the two halves sit in different translation units.
        out.add(MiniCase.builder("c762-r297-container-xtu-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297a.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n")
                .file("r297b.cpp", HEAD
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- C: one sink, two callers.
        out.add(MiniCase.builder(
                        "c762-r297-container-domain-two-callers-agree-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_one() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_two() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(20);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder(
                        "c762-r297-container-domain-two-callers-correct-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_one() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = new char[10];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_two() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = new char[20];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder(
                        "c762-r297-container-domain-two-callers-disagree-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_one() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = new char[10];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_two() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(20);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- D: the two sides have to name the same element.
        out.add(MiniCase.builder("c762-r297-container-other-element-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[1];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // Two appends of different allocators: the element tells them
        // apart.
        out.add(MiniCase.builder("c762-r297-container-first-element-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *first = new char[10];\n"
                        + "  char *second = (char *)malloc(20);\n"
                        + "  v.push_back(first);\n"
                        + "  v.push_back(second);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r297-container-second-element-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *first = new char[10];\n"
                        + "  char *second = (char *)malloc(20);\n"
                        + "  v.push_back(first);\n"
                        + "  v.push_back(second);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[1];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- E: the container is handed over by reference.
        out.add(MiniCase.builder("c762-r297-container-reference-parameter-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> &v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> &v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- F: the element is read through a member call.  A list has
        //    no subscript, so the element comes out of `back()` - and
        //    `back()` reads the LAST element, not the first.
        out.add(MiniCase.builder("c762-r297-container-list-back-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", LIST_HEAD
                        + "void r297_sink(list<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  list<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(list<char *> v) {\n"
                        + "  char *d = v.back();\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r297-container-list-back-new-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", LIST_HEAD
                        + "void r297_sink(list<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  list<char *> v;\n"
                        + "  char *p = new char[10];\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(list<char *> v) {\n"
                        + "  char *d = v.back();\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // The gauge of the last element: the dirty pointer is the FIRST
        // one, and `back()` reads the last, which nobody dirtied.
        out.add(MiniCase.builder(
                        "c762-r297-container-list-back-last-element-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", LIST_HEAD
                        + "void r297_sink(list<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  list<char *> v;\n"
                        + "  char *first = (char *)malloc(10);\n"
                        + "  char *last = new char[10];\n"
                        + "  v.push_back(first);\n"
                        + "  v.push_back(last);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(list<char *> v) {\n"
                        + "  char *d = v.back();\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // The other way round: the last element is the dirty one.
        out.add(MiniCase.builder(
                        "c762-r297-container-list-back-last-element-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", LIST_HEAD
                        + "void r297_sink(list<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  list<char *> v;\n"
                        + "  char *first = new char[10];\n"
                        + "  char *last = (char *)malloc(10);\n"
                        + "  v.push_back(first);\n"
                        + "  v.push_back(last);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(list<char *> v) {\n"
                        + "  char *d = v.back();\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- G: the same two shapes under the lowering the corpus uses.
        //    The corpus driver asks the TAC to keep the method name as
        //    the callee of a member call (the R88A-1 shape), and that
        //    is a different lowering of the same source - the analysis
        //    has to read both.
        out.add(MiniCase.builder(
                        "c762-r297-container-modern-malloc-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .memberCallName()
                .file("r297.cpp", HEAD
                        + "void r297_sink(vector<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  vector<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(vector<char *> v) {\n"
                        + "  char *d = v[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder(
                        "c762-r297-container-modern-list-back-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .memberCallName()
                .file("r297.cpp", LIST_HEAD
                        + "void r297_sink(list<char *> v);\n"
                        + "void r297_bad() {\n"
                        + "  list<char *> v;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  v.push_back(p);\n"
                        + "  r297_sink(v);\n"
                        + "}\n"
                        + "void r297_sink(list<char *> v) {\n"
                        + "  char *d = v.back();\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // -- H: a container whose element is filled by a SUBSCRIPT rather
        //    than by a member call.  `m[0] = p` is lowered to a pointer
        //    arithmetic step plus a store, so the pointer enters the
        //    container the way it enters an array - and the front end
        //    cannot name the container's type, so the step is not a
        //    pointer arithmetic step and not an array step either.
        //
        //    This is the case that pins the discriminator: a step on a
        //    POINTER addresses the memory below it, a step on anything
        //    else addresses a place of its own.  Get that wrong and the
        //    two sides of the call disagree by one step - the caller
        //    says "element 0", the callee says "the thing element 0
        //    points at" - and the flow goes silent.
        out.add(MiniCase.builder("c762-r297-map-malloc-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message(MSG_MALLOC)
                .file("r297.cpp", MAP_HEAD
                        + "void r297_sink(map<int, char *> m);\n"
                        + "void r297_bad() {\n"
                        + "  map<int, char *> m;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  m[0] = p;\n"
                        + "  r297_sink(m);\n"
                        + "}\n"
                        + "void r297_sink(map<int, char *> m) {\n"
                        + "  char *d = m[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder(
                        "c762-r297-map-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", MAP_HEAD
                        + "void r297_sink(map<int, char *> m);\n"
                        + "void r297_bad() {\n"
                        + "  map<int, char *> m;\n"
                        + "  char *p = new char[10];\n"
                        + "  m[0] = p;\n"
                        + "  r297_sink(m);\n"
                        + "}\n"
                        + "void r297_sink(map<int, char *> m) {\n"
                        + "  char *d = m[0];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        // The element has to be the same one: the caller filled element
        // 0 and the callee reads element 1.
        out.add(MiniCase.builder("c762-r297-map-other-element-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r297.cpp", MAP_HEAD
                        + "void r297_sink(map<int, char *> m);\n"
                        + "void r297_bad() {\n"
                        + "  map<int, char *> m;\n"
                        + "  char *p = (char *)malloc(10);\n"
                        + "  m[0] = p;\n"
                        + "  r297_sink(m);\n"
                        + "}\n"
                        + "void r297_sink(map<int, char *> m) {\n"
                        + "  char *d = m[1];\n"
                        + "  delete [] d;\n"
                        + "}\n")
                .build());

        return out;
    }
}
