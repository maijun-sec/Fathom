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

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R293: the allocator of a pointer that travels <em>back</em> through a
 * return value (CWE-762).
 *
 * <p>R291 made the cross-function view work in one direction: the caller
 * hands a pointer to the callee, and the callee releases it. The opposite
 * direction was still invisible - a callee that allocates a pointer and
 * hands it back leaves the caller with an unknown allocator, so the
 * caller cannot tell whether its own release matches.</p>
 *
 * <p>The Juliet CWE-762 flows 42 and 61 are exactly that shape: the
 * allocation sits in a helper that returns the pointer, and the release
 * sits in the caller.</p>
 */
public final class R293ReturnValueAllocatorCases {

    private R293ReturnValueAllocatorCases() {}

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: a scalar new handed back and released with delete[]
        out.add(MiniCase.builder("c762-r293-return-new-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete[] called on non-array new allocation")
                .file("r293.cpp",
                        "static char *r293_source() {\n"
                        + "  char *data = new char;\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_bad() {\n"
                        + "  char *data = r293_source();\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- B: the same pointer released with delete() is the correct pairing
        out.add(MiniCase.builder("c762-r293-return-new-delete-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r293.cpp",
                        "static char *r293_source() {\n"
                        + "  char *data = new char;\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_good() {\n"
                        + "  char *data = r293_source();\n"
                        + "  delete data;\n"
                        + "}\n")
                .build());

        // -- C: an array new handed back and released with delete[]
        out.add(MiniCase.builder("c762-r293-return-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r293.cpp",
                        "static char *r293_source() {\n"
                        + "  char *data = new char[10];\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_good() {\n"
                        + "  char *data = r293_source();\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- D: a malloc'd pointer handed back and released with free()
        out.add(MiniCase.builder("c762-r293-return-malloc-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r293.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "static char *r293_source() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_good() {\n"
                        + "  char *data = r293_source();\n"
                        + "  free(data);\n"
                        + "}\n")
                .build());

        // -- E: the same pointer released with delete() is a mismatch
        out.add(MiniCase.builder("c762-r293-return-malloc-delete-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r293.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static char *r293_source() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_bad() {\n"
                        + "  char *data = r293_source();\n"
                        + "  delete data;\n"
                        + "}\n")
                .build());

        // -- F: the pointer travels back through two functions
        out.add(MiniCase.builder("c762-r293-return-two-hops-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete[] called on non-array new allocation")
                .file("r293.cpp",
                        "static char *r293_source() {\n"
                        + "  char *data = new char;\n"
                        + "  return data;\n"
                        + "}\n"
                        + "static char *r293_middle() {\n"
                        + "  char *data = r293_source();\n"
                        + "  return data;\n"
                        + "}\n"
                        + "void r293_bad() {\n"
                        + "  char *data = r293_middle();\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        return out;
    }
}
