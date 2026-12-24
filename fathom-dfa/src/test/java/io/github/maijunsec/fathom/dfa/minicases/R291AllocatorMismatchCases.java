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
 * R291: the allocator of a pointer and the routine that releases it have to
 * match (CWE-762).
 *
 * <p>Two things were missing before R291.</p>
 *
 * <ul>
 *   <li><b>The release form.</b>  {@code delete} and {@code delete[]} were
 *       both lowered to one instruction without the bracket, so a scalar
 *       {@code new T} released with {@code delete[]} (and an array
 *       {@code new T[]} released with {@code delete}) was
 *       indistinguishable from the correct pairing.</li>
 *   <li><b>The allocator across a call boundary.</b>  A callee that
 *       releases a pointer it received cannot know which allocator owns
 *       it, so the mismatch was invisible whenever the allocation and the
 *       release sat in different functions - which is how the Juliet
 *       CWE-762 families are built.</li>
 * </ul>
 */
public final class R291AllocatorMismatchCases {

    private R291AllocatorMismatchCases() {}

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: delete[] on a scalar new - the bracket does not match
        out.add(MiniCase.builder("c762-r291-delete-array-on-scalar-new-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete[] called on non-array new allocation")
                .file("r291.cpp",
                        "void r291_bad() {\n"
                        + "  char *data = new char;\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- B: delete on an array new - the bracket does not match
        out.add(MiniCase.builder("c762-r291-delete-on-array-new-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete (no []) called on new[] allocation")
                .file("r291.cpp",
                        "void r291_bad() {\n"
                        + "  char *data = new char[10];\n"
                        + "  delete data;\n"
                        + "}\n")
                .build());

        // -- C: the correct pairings stay silent
        out.add(MiniCase.builder("c762-r291-delete-array-on-array-new-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r291.cpp",
                        "void r291_good() {\n"
                        + "  char *data = new char[10];\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r291-delete-on-scalar-new-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r291.cpp",
                        "void r291_good() {\n"
                        + "  char *data = new char;\n"
                        + "  delete data;\n"
                        + "}\n")
                .build());

        // -- D: a malloc'd pointer released with delete, across a call
        out.add(MiniCase.builder("c762-r291-malloc-delete-cross-function-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r291.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r291_sink(char *data) {\n"
                        + "  delete data;\n"
                        + "}\n"
                        + "void r291_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r291_sink(data);\n"
                        + "}\n")
                .build());

        // -- E: the same pointer released with free() is the correct pairing
        out.add(MiniCase.builder("c762-r291-malloc-free-cross-function-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r291.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "static void r291_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "void r291_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r291_sink(data);\n"
                        + "}\n")
                .build());

        // -- F: a new'd pointer released with free(), across a call
        out.add(MiniCase.builder("c762-r291-new-free-cross-function-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("free() called on C++ new/new[] allocation")
                .file("r291.cpp",
                        "extern void free(void *p);\n"
                        + "static void r291_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "void r291_bad() {\n"
                        + "  char *data = new char;\n"
                        + "  r291_sink(data);\n"
                        + "}\n")
                .build());

        // -- G: a new'd pointer released with delete() is the correct pairing
        out.add(MiniCase.builder("c762-r291-new-delete-cross-function-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r291.cpp",
                        "static void r291_sink(char *data) {\n"
                        + "  delete data;\n"
                        + "}\n"
                        + "void r291_good() {\n"
                        + "  char *data = new char;\n"
                        + "  r291_sink(data);\n"
                        + "}\n")
                .build());

        // -- H: the same, but the release sits in another translation unit
        out.add(MiniCase.builder("c762-r291-malloc-delete-cross-file-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("sink.cpp",
                        "void r291_sink(char *data) {\n"
                        + "  delete data;\n"
                        + "}\n")
                .file("caller.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void r291_sink(char *data);\n"
                        + "void r291_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r291_sink(data);\n"
                        + "}\n")
                .build());

        return out;
    }
}
