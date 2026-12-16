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

import org.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R294: two calls the cross-function allocator view could not see
 * (CWE-762).
 *
 * <p>A call through a <b>function pointer</b> names a variable, and the
 * allocator view only knew the variable's name - so the call never
 * reached the function it really calls.  The IR carries the target as
 * a string constant, so the call site can be resolved.</p>
 *
 * <p>A C++ <b>reference parameter</b> is the caller's own variable, so
 * an assignment to it inside the callee changes what the caller holds.
 * The front end keeps the reference in the parameter's type, so the
 * write is visible and the caller can learn the new pointer from it.</p>
 *
 * <p>The by-value case is the discriminator: a pointer parameter that
 * is <em>not</em> a reference is a copy, and the caller's variable
 * keeps whatever it had.  {@code c762-r294-by-value-parameter-quiet}
 * pins that silence - a write-back that ignored the reference would
 * turn it into a false positive.</p>
 */
public final class R294IndirectCallReferenceCases {

    private R294IndirectCallReferenceCases() {}

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the call goes through a function pointer, and the
        //    pointer's target releases the caller's malloc'd block
        //    with delete[] - the mismatch the flow hides.
        out.add(MiniCase.builder("c762-r294-funcptr-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r294.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r294_sink(char *data) { delete [] data; }\n"
                        + "void r294_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  void (*fp)(char *) = r294_sink;\n"
                        + "  fp(data);\n"
                        + "}\n")
                .build());

        // -- B: the same call with the matching release stays quiet
        out.add(MiniCase.builder("c762-r294-funcptr-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r294.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "static void r294_sink(char *data) { free(data); }\n"
                        + "void r294_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  void (*fp)(char *) = r294_sink;\n"
                        + "  fp(data);\n"
                        + "}\n")
                .build());

        // -- C: a new[] block released with delete[] through the
        //    pointer is the correct pairing
        out.add(MiniCase.builder("c762-r294-funcptr-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r294.cpp",
                        "static void r294_sink(char *data) { delete [] data; }\n"
                        + "void r294_good() {\n"
                        + "  char *data = new char[100];\n"
                        + "  void (*fp)(char *) = r294_sink;\n"
                        + "  fp(data);\n"
                        + "}\n")
                .build());

        // -- D: the callee rebinds the caller's variable through a
        //    reference parameter, and the caller releases it with the
        //    wrong form
        out.add(MiniCase.builder("c762-r294-reference-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r294.cpp",
                        "extern void *calloc(unsigned long n, unsigned long s);\n"
                        + "static void r294_source(char * &data) {\n"
                        + "  data = (char *)calloc(100, 1);\n"
                        + "}\n"
                        + "void r294_bad() {\n"
                        + "  char *data = 0;\n"
                        + "  r294_source(data);\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- E: the same reference write-back with the matching
        //    release stays quiet
        out.add(MiniCase.builder("c762-r294-reference-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r294.cpp",
                        "static void r294_source(char * &data) {\n"
                        + "  data = new char[100];\n"
                        + "}\n"
                        + "void r294_good() {\n"
                        + "  char *data = 0;\n"
                        + "  r294_source(data);\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- F: a calloc'd block released with free() through the
        //    reference stays quiet
        out.add(MiniCase.builder("c762-r294-reference-malloc-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r294.cpp",
                        "extern void *calloc(unsigned long n, unsigned long s);\n"
                        + "extern void free(void *p);\n"
                        + "static void r294_source(char * &data) {\n"
                        + "  data = (char *)calloc(100, 1);\n"
                        + "}\n"
                        + "void r294_good() {\n"
                        + "  char *data = 0;\n"
                        + "  r294_source(data);\n"
                        + "  free(data);\n"
                        + "}\n")
                .build());

        // -- G: the discriminator.  A by-value pointer parameter is
        //    a copy: the callee's assignment does not reach the
        //    caller, so the caller's new[] block keeps its allocator
        //    and delete[] stays correct.
        out.add(MiniCase.builder("c762-r294-by-value-parameter-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r294.cpp",
                        "extern void *calloc(unsigned long n, unsigned long s);\n"
                        + "static void r294_helper(char *data) {\n"
                        + "  data = (char *)calloc(100, 1);\n"
                        + "}\n"
                        + "void r294_good() {\n"
                        + "  char *data = new char[100];\n"
                        + "  r294_helper(data);\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- H: the write-back does not travel through a second
        //    reference yet.  A middle function that passes its own
        //    reference parameter on to a helper does not rebind it
        //    itself, so the caller's variable stays unknown.
        out.add(MiniCase.builder("c762-r294-reference-two-hops-gap",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .file("r294.cpp",
                        "extern void *calloc(unsigned long n, unsigned long s);\n"
                        + "static void r294_source(char * &data) {\n"
                        + "  data = (char *)calloc(100, 1);\n"
                        + "}\n"
                        + "static void r294_middle(char * &data) {\n"
                        + "  r294_source(data);\n"
                        + "}\n"
                        + "void r294_bad() {\n"
                        + "  char *data = 0;\n"
                        + "  r294_middle(data);\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        return out;
    }
}
