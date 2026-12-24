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
 * R296: a file-scope variable (CWE-762 / CWE-590).
 *
 * <p>Every cross-function mechanism before R296 handed a pointer over
 * <em>through a call</em>.  A file-scope variable does it without one:
 * the write and the release sit in two functions and the object between
 * them is the variable itself, so there is no call site to look at.
 * The IR had no way to say that either - a use of a file-scope variable
 * and a local of the same name were the same SSA name
 * ({@code data_0}).</p>
 *
 * <p>What these cases pin down:</p>
 *
 * <ul>
 *   <li><b>cross-procedure</b> - the allocation and the release sit in
 *       different functions, and {@code c762-r296-global-xtu-...} puts
 *       them in different translation units as well;</li>
 *   <li><b>cross-TU</b> - a variable with external linkage is one
 *       object for the whole program, so a writer in one unit and a
 *       reader in another see the same object; a variable with
 *       internal linkage ({@code static}) is one object per unit, so
 *       two units' statics of the same name are two objects and stay
 *       apart ({@code c762-r296-global-xtu-static-quiet});</li>
 *   <li><b>domain sensitivity</b> - two functions may write two
 *       different allocators into the same variable, and the release
 *       sees whichever ran last.  A release that one of the writers
 *       would make correct therefore stays silent
 *       ({@code c762-r296-global-two-writers-disagree-quiet}), while
 *       two writers that agree are still caught
 *       ({@code c762-r296-global-two-writers-agree-report});</li>
 *   <li><b>points-to</b> - a local that shadows the file-scope variable
 *       is a different object.  {@code c762-r296-global-shadowed-
 *       local-quiet} releases the <em>local</em> with the pairing the
 *       local is right about; a view that mistook it for the global
 *       would report it against the global's allocator;</li>
 *   <li><b>the chain</b> - a global that holds another global's
 *       pointer only learns its kind once the other one's kind is
 *       known, so the resolution has to reach a fixed point
 *       ({@code c762-r296-global-chain-report}).</li>
 * </ul>
 */
public final class R296GlobalVariableCases {

    private R296GlobalVariableCases() {}

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the write and the release sit in two functions of the
        //    same translation unit.
        out.add(MiniCase.builder("c762-r296-global-malloc-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r296-global-malloc-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  free(r296_g);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r296-global-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = new char[10];\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r296-global-new-array-delete-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete (no []) called on new[] allocation")
                .file("r296.cpp",
                        "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = new char[10];\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete r296_g;\n"
                        + "}\n")
                .build());

        // -- B: the write and the release sit in two translation units.
        //    A variable with external linkage is one object for the
        //    whole program, so the writer's unit and the reader's unit
        //    see the same object.
        out.add(MiniCase.builder("c762-r296-global-xtu-malloc-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296a.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n")
                .file("r296b.cpp",
                        "extern char *r296_g;\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        // -- C: two units' statics of the same name are two objects.
        out.add(MiniCase.builder("c762-r296-global-xtu-static-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296a.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n")
                .file("r296b.cpp",
                        "static char *r296_g;\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        // -- D: domain sensitivity.  Two writers, two allocators: the
        //    release sees whichever ran last, so a release one of them
        //    would make correct stays silent.
        out.add(MiniCase.builder("c762-r296-global-two-writers-disagree-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init_malloc() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_init_new() {\n"
                        + "  r296_g = new char[10];\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r296-global-two-writers-agree-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init1() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_init2() {\n"
                        + "  r296_g = (char *)malloc(20);\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        // -- E: the discriminator.  A local that shadows the file-scope
        //    variable is a different object: the release below is
        //    correct for the local, and the global's allocator must not
        //    be applied to it.
        out.add(MiniCase.builder("c762-r296-global-shadowed-local-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  char *r296_g = new char[10];\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        // -- F: the chain.  One global holds another global's pointer,
        //    so its kind is only known once the other's is.
        out.add(MiniCase.builder("c762-r296-global-chain-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g1;\n"
                        + "char *r296_g2;\n"
                        + "void r296_init() {\n"
                        + "  r296_g1 = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_copy() {\n"
                        + "  r296_g2 = r296_g1;\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  delete [] r296_g2;\n"
                        + "}\n")
                .build());

        // -- G: the release happens on a COPY of the global.  The copy
        //    is a local, and the local is what the release names - so
        //    the copy has to carry the global's kind.
        out.add(MiniCase.builder("c762-r296-global-copy-release-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  char *r296_copy = r296_g;\n"
                        + "  delete [] r296_copy;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r296-global-copy-release-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "char *r296_g;\n"
                        + "void r296_init() {\n"
                        + "  r296_g = new char[10];\n"
                        + "}\n"
                        + "void r296_rel() {\n"
                        + "  char *r296_copy = r296_g;\n"
                        + "  delete [] r296_copy;\n"
                        + "}\n")
                .build());

        // -- H: a block-scope `static` has STATIC storage duration: it
        //    lives for the whole run of the program, not for the life
        //    of the block.
        out.add(MiniCase.builder("c590-r296-block-static-delete-array-report",
                        "CWE-590", FreeNonHeapChecker.class)
                .expect(1)
                .message("free() called on STATIC memory")
                .file("r296.cpp",
                        "void r296_rel() {\n"
                        + "  static char r296_buf[100];\n"
                        + "  char *r296_p = r296_buf;\n"
                        + "  delete [] r296_p;\n"
                        + "}\n")
                .build());

        // -- I: a file-scope variable that IS an object in static
        //    storage.  Its kind is STATIC by definition: that is where
        //    it lives.
        out.add(MiniCase.builder("c590-r296-global-array-free-report",
                        "CWE-590", FreeNonHeapChecker.class)
                .expect(1)
                .message("free() called on STATIC memory")
                .file("r296.cpp",
                        "extern void free(void *p);\n"
                        + "char r296_buf[100];\n"
                        + "void r296_rel() {\n"
                        + "  free(r296_buf);\n"
                        + "}\n")
                .build());

        // -- J: a file-scope pointer nobody assigned.  The memory it
        //    points at is unknown, so nothing can be confirmed.
        out.add(MiniCase.builder("c590-r296-global-pointer-unassigned-free-quiet",
                        "CWE-590", FreeNonHeapChecker.class)
                .expect(0)
                .file("r296.cpp",
                        "extern void free(void *p);\n"
                        + "char *r296_g;\n"
                        + "void r296_rel() {\n"
                        + "  free(r296_g);\n"
                        + "}\n")
                .build());

        // -- K: the write and the release in one function.  The body's
        //    own check reports it, and the cross-function view must not
        //    report it a second time.
        out.add(MiniCase.builder("c762-r296-global-same-function-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r296.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "char *r296_g;\n"
                        + "void r296_bad() {\n"
                        + "  r296_g = (char *)malloc(10);\n"
                        + "  delete [] r296_g;\n"
                        + "}\n")
                .build());

        return out;
    }
}
