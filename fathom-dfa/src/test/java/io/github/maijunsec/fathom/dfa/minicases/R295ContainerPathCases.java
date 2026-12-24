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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R295: a pointer that travels inside a container (CWE-762).
 *
 * <p>The cross-function allocator view could not see a call in which the
 * caller does not hand the pointer over but hands over something that
 * <em>holds</em> it.  Three shapes have one root, and all three are a
 * <em>path</em>:</p>
 *
 * <ul>
 *   <li>the caller passes the <b>address</b> of its pointer and the
 *       callee dereferences it - the path is one dereference;</li>
 *   <li>the caller puts the pointer into an <b>array element</b> and the
 *       callee reads the element - the path is that element;</li>
 *   <li>the caller puts the pointer into a <b>struct member</b> and the
 *       callee reads the member - the path is that member.</li>
 * </ul>
 *
 * <p>What these cases pin down:</p>
 *
 * <ul>
 *   <li><b>cross-procedure</b> - the allocation and the release sit in
 *       different functions, and {@code c762-r295-cross-file-...} puts
 *       them in different translation units as well;</li>
 *   <li><b>points-to</b> - the address of the caller's variable is
 *       resolved to that variable, and the element the callee reads is
 *       the element the caller filled.  The discriminator
 *       {@code c762-r295-array-other-element-quiet} reads a
 *       <em>different</em> element on purpose: a path that only matched
 *       "some element of the array" would report it;</li>
 *   <li><b>domain sensitivity</b> - a helper that two callers fill with
 *       different allocators keeps the two contexts apart:
 *       {@code c762-r295-domain-two-callers-report} has one caller that
 *       got the pairing wrong and one that got it right, and the
 *       finding is reported for the wrong one instead of being lost to
 *       a merged "the kind is unknown" answer.</li>
 * </ul>
 */
public final class R295ContainerPathCases {

    private R295ContainerPathCases() {}

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the caller passes the ADDRESS of its pointer and the
        //    callee dereferences it.  The value that travels is the
        //    caller's variable, not the address.
        out.add(MiniCase.builder("c762-r295-address-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  delete [] data;\n"
                        + "}\n"
                        + "void r295_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-address-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "static void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-address-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "static void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  delete [] data;\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = new char[100];\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .build());

        // -- B: the caller puts the pointer into an array element and
        //    the callee reads that element.
        out.add(MiniCase.builder("c762-r295-array-element-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r295_sink(char *dataArray[]) {\n"
                        + "  delete [] dataArray[2];\n"
                        + "}\n"
                        + "void r295_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  char *dataArray[5];\n"
                        + "  dataArray[2] = data;\n"
                        + "  r295_sink(dataArray);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-array-element-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "static void r295_sink(char *dataArray[]) {\n"
                        + "  free(dataArray[2]);\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  char *dataArray[5];\n"
                        + "  dataArray[2] = data;\n"
                        + "  r295_sink(dataArray);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-array-element-new-array-delete-array-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "static void r295_sink(char *dataArray[]) {\n"
                        + "  delete [] dataArray[2];\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = new char[100];\n"
                        + "  char *dataArray[5];\n"
                        + "  dataArray[2] = data;\n"
                        + "  r295_sink(dataArray);\n"
                        + "}\n")
                .build());

        // -- C: the caller puts the pointer into a struct member and
        //    the callee reads that member.
        out.add(MiniCase.builder("c762-r295-struct-member-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "typedef struct { char *structFirst; } r295_struct;\n"
                        + "static void r295_sink(r295_struct myStruct) {\n"
                        + "  delete [] myStruct.structFirst;\n"
                        + "}\n"
                        + "void r295_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_struct myStruct;\n"
                        + "  myStruct.structFirst = data;\n"
                        + "  r295_sink(myStruct);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-struct-member-free-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "extern void free(void *p);\n"
                        + "typedef struct { char *structFirst; } r295_struct;\n"
                        + "static void r295_sink(r295_struct myStruct) {\n"
                        + "  free(myStruct.structFirst);\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_struct myStruct;\n"
                        + "  myStruct.structFirst = data;\n"
                        + "  r295_sink(myStruct);\n"
                        + "}\n")
                .build());

        // -- D: domain sensitivity.  One helper, two callers, two
        //    allocators.  The contexts are kept apart: the caller that
        //    got the pairing wrong is still reported, and the caller
        //    that got it right does not turn it into a false positive.
        out.add(MiniCase.builder("c762-r295-domain-two-callers-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  delete [] data;\n"
                        + "}\n"
                        + "void r295_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_sink(&data);\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = new char[100];\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .build());

        out.add(MiniCase.builder("c762-r295-domain-two-callers-agree-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "static void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  delete [] data;\n"
                        + "}\n"
                        + "void r295_good1() {\n"
                        + "  char *data = new char[100];\n"
                        + "  r295_sink(&data);\n"
                        + "}\n"
                        + "void r295_good2() {\n"
                        + "  char *data = new char[100];\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .build());

        // -- E: the two sides live in different translation units.
        out.add(MiniCase.builder("c762-r295-cross-file-address-delete-array-report",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(1)
                .message("delete/delete[] called on non-heap (malloc/calloc) pointer")
                .file("r295a.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "void r295_sink(char **dataPtr);\n"
                        + "void r295_bad() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  r295_sink(&data);\n"
                        + "}\n")
                .file("r295b.cpp",
                        "void r295_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  delete [] data;\n"
                        + "}\n")
                .build());

        // -- F: the discriminator.  The callee reads a DIFFERENT
        //    element than the caller filled, so the caller's malloc'd
        //    pointer is not what is released.  A view that only knew
        //    "some element of this array is dirty" would report this.
        out.add(MiniCase.builder("c762-r295-array-other-element-quiet",
                        "CWE-762", FreeNonHeapChecker.class)
                .expect(0)
                .file("r295.cpp",
                        "extern void *malloc(unsigned long size);\n"
                        + "static void r295_sink(char *dataArray[]) {\n"
                        + "  delete [] dataArray[3];\n"
                        + "}\n"
                        + "void r295_good() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  char *dataArray[5];\n"
                        + "  dataArray[2] = data;\n"
                        + "  r295_sink(dataArray);\n"
                        + "}\n")
                .build());

        return out;
    }
}
