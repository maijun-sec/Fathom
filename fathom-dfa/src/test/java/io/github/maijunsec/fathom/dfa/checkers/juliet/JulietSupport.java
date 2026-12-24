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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Shared Juliet C/C++ header stubs so the TAC builder can lower
 * Juliet testcases without requiring the local
 * {@code D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcasesupport}
 * directory at parse time.
 *
 * <p>Juliet's helpers (e.g. {@code std_testcase.h},
 * {@code std_testcase_io.h}) declare types such as
 * {@code twoIntsStruct}, {@code printLine(...)}, and
 * {@code CWE_xxx_bad() / CWE_xxx_good()} families. The TAC builder
 * already produces sensible fallbacks for unresolved references
 * (it issues a {@code Comment} instead of a {@code Call}), but the
 * build becomes much cleaner if the type names and function
 * signatures are visible to the CDT parser.</p>
 *
 * <p>The stub is intentionally minimal &mdash; only the types and
 * function signatures Juliet actually uses, not the real
 * implementations. Anything that links against the stub gets a
 * {@code TacConst} placeholder for the return value and a no-op
 * for the body. That is enough for the test runners to drive the
 * analysis pipeline.</p>
 */
public final class JulietSupport {

    private JulietSupport() {}

    /** The C-side stub header used by the runner. */
    public static final String C_HEADER = ""
            // C99 <stdint.h> fixed-width integer typedefs.
            // R52: without these, casts like `(int64_t *)` resolve
            // to a CDT ProblemType (Pointee=?`) and the TAC builder
            // falls back to `int*` for the cast type, which collapses
            // the element size from 8 to 4. The downstream OOB
            // checker then sees `bound = 100 bytes / 4 = 25` for
            // `int* data = (int64_t *)ALLOCA(50*8)` and either
            // over-fires (FP) or under-fires (FN) depending on the
            // loop bound. The fixed-width typedefs on Linux x86-64
            // are long long (8 bytes) for int64_t and int (4 bytes)
            // for int32_t; we use the same mapping here so the
            // TAC type carries the right PrimitiveKind.
            + "typedef signed char        int8_t;\n"
            + "typedef short              int16_t;\n"
            + "typedef int                int32_t;\n"
            + "typedef long long          int64_t;\n"
            + "typedef unsigned char      uint8_t;\n"
            + "typedef unsigned short     uint16_t;\n"
            + "typedef unsigned int       uint32_t;\n"
            + "typedef unsigned long long uint64_t;\n"
            + "typedef long long          int_least64_t;\n"
            + "typedef long long          int_fast64_t;\n"
            + "typedef int                int_least32_t;\n"
            + "typedef int                int_fast32_t;\n"
            + "typedef short              int_least16_t;\n"
            + "typedef short              int_fast16_t;\n"
            + "typedef signed char        int_least8_t;\n"
            + "typedef signed char        int_fast8_t;\n"
            // SIZE_MAX and PTRDIFF_MAX (also in <stdint.h>)
            + "typedef unsigned long      size_t;\n"
            + "typedef long               ptrdiff_t;\n"
            // C types
            + "typedef struct { int intOne; int intTwo; } twoIntsStruct;\n"
            + "typedef struct { int intOne; } oneIntStruct;\n"
            + "typedef struct { void* data; } onePointerStruct;\n"
            // Common sink helpers (no-ops)
            + "void printLine(const char* s);\n"
            + "void printIntLine(int i);\n"
            + "void printLongLine(long l);\n"
            + "void printLongLongLine(long long ll);\n"
            + "void printStructLine(const twoIntsStruct* s);\n"
            + "void printWLine(const wchar_t* s);\n"
            + "void printWcharLine(wchar_t wc);\n"
            // Allocation family (so they parse as TacConst callees)
            + "void* malloc(unsigned long size);\n"
            + "void* calloc(unsigned long nmemb, unsigned long size);\n"
            + "void* realloc(void* ptr, unsigned long size);\n"
            + "void  free(void* ptr);\n"
            // File / network family
            + "int   open(const char* path, int flags);\n"
            + "int   close(int fd);\n"
            + "int   access(const char* path, int mode);\n"
            // String / IO
            + "int   printf(const char* fmt, ...);\n"
            + "int   sprintf(char* str, const char* fmt, ...);\n"
            + "int   snprintf(char* str, unsigned long n, const char* fmt, ...);\n"
            + "char* gets(char* s);\n"
            + "char* fgets(char* s, int n, void* stream);\n"
            + "int   scanf(const char* fmt, ...);\n"
            + "int   fscanf(void* stream, const char* fmt, ...);\n"
            + "int   sscanf(const char* s, const char* fmt, ...);\n"
            + "int   system(const char* cmd);\n"
            // String ops
            + "char* strcpy(char* dst, const char* src);\n"
            + "char* strcat(char* dst, const char* src);\n"
            + "char* strdup(const char* s);\n"
            + "unsigned long strlen(const char* s);\n"
            // R130: Win32 security / impersonation declarations.
            // The Juliet CWE-252 w32ImpersonateSelf family uses a
            // *bare* expression statement (not an assignment) like
            //   `ImpersonateSelf(SecurityImpersonation);`
            // which CDT would otherwise parse as a K&R-style
            // implicit-int function declarator (because
            // `ImpersonateSelf` is unknown to the parser and
            // `<windows.h>` is not on the include path). That
            // misparse silently drops the body, so
            // UncheckedReturnChecker never sees the call and
            // every w32ImpersonateSelf bad() variant slips
            // through as FN. Pre-declaring `ImpersonateSelf`
            // (and the `SECURITY_IMPERSONATION_LEVEL` enum plus
            // the `SecurityImpersonation` constant it takes)
            // removes the ambiguity: CDT now recognises the
            // identifier as a function and parses the bare
            // statement as a function call. The Cwe252
            // w32ImpersonateSelf family then produces the
            // expected CWE-252 finding.
            + "typedef int BOOL;\n"
            + "typedef unsigned long DWORD;\n"
            + "typedef int SECURITY_IMPERSONATION_LEVEL;\n"
            + "static const SECURITY_IMPERSONATION_LEVEL SecurityImpersonation = 2;\n"
            + "BOOL ImpersonateSelf(SECURITY_IMPERSONATION_LEVEL level);\n"
            // R269: the corpus's constant conditions.
            //
            // Juliet's std_testcase.h declares
            //   extern const int GLOBAL_CONST_TRUE;
            //   extern const int GLOBAL_CONST_FALSE;
            //   extern const int GLOBAL_CONST_FIVE;
            // and defines them in the support file io.c:
            //   const int GLOBAL_CONST_TRUE  = 1;
            //   const int GLOBAL_CONST_FALSE = 0;
            //   const int GLOBAL_CONST_FIVE  = 5;
            //
            // The header states the intent explicitly: "The variables
            // below are declared 'const', so a tool should be able to
            // identify that reads of these will always return their
            // initialized values." A const object has one value for
            // the whole program, so that guarantee survives the fact
            // that the definition sits in another translation unit.
            //
            // Without the values the testcase's own translation unit
            // cannot resolve the condition, the arm behind
            // `if (GLOBAL_CONST_FALSE)` stays live, and the value that
            // arm writes reaches the merge and destroys it - which
            // turned the goodG2B variants of the "09".."15" flow
            // variants into false positives once the TAC started
            // emitting the merge Phi.
            //
            // The three const objects and the three plain ones are
            // both mirrored, because the analysed program in the
            // runner IS the testcase plus this stub - there is no
            // other translation unit in it, so "nothing writes it"
            // holds inside the analysed program.
            //
            // For the plain (non-const) objects the header only
            // promises that they are "never assigned any other
            // value", which is a property of the program rather than
            // of the language - but inside the analysed program the
            // promise holds, and the engine's resolution is guarded
            // the same way: a function that defines the name itself
            // shadows the global
            // (ConstantPropagation.GlobalConstants.shadowed), so a
            // write inside the analysed code disables the
            // resolution.
            + "const int GLOBAL_CONST_TRUE = 1;\n"
            + "const int GLOBAL_CONST_FALSE = 0;\n"
            + "const int GLOBAL_CONST_FIVE = 5;\n"
            + "int globalTrue = 1;\n"
            + "int globalFalse = 0;\n"
            + "int globalFive = 5;\n"
            // R387: the corpus' constant FUNCTIONS.
            //
            // Juliet's std_testcase_io.h declares
            //   int globalReturnsTrue();
            //   int globalReturnsFalse();
            //   int globalReturnsTrueOrFalse();
            // and defines the first two in the support file io.c:
            //   int globalReturnsTrue()  { return 1; }
            //   int globalReturnsFalse() { return 0; }
            //   int globalReturnsTrueOrFalse() { return (rand() % 2); }
            //
            // The support file states the intent explicitly: "The two
            // functions always return 1 or 0, so a tool should be able to
            // identify that uses of these functions will always return
            // these values".
            //
            // The stub header stood in for io.c and carried NEITHER the
            // declarations nor the two constant bodies, so a branch on
            // one of them was a branch on an unknown value: the engine
            // had to keep both arms live, and a release that the corpus
            // proves to run on every path looked like a release on one
            // path only.  That is the Juliet CWE-401 flows 11 and 17.
            //
            // The third one is deliberately declared WITHOUT a body: it
            // returns rand() % 2, so it is NOT constant and the branch on
            // it has to stay open - that is the Juliet CWE-401 flow 12,
            // whose leak is real.
            //
            // The same argument as the const objects above applies: the
            // analysed program in the runner IS the testcase plus this
            // stub, so a definition that sits in this stub is a
            // definition the engine may read.
            + "int globalReturnsTrue();\n"
            + "int globalReturnsFalse();\n"
            + "int globalReturnsTrueOrFalse();\n"
            + "int globalReturnsTrue() { return 1; }\n"
            + "int globalReturnsFalse() { return 0; }\n";

    /** The C++-side stub header (Juliet's C++ test cases use the
     *  same basic types but pull in extra overloads). */
    public static final String CPP_HEADER = C_HEADER
            + "#include <wchar.h>\n"
            + "namespace std {\n"
            + "  struct ostream {};\n"
            + "  struct wostream {};\n"
            + "  struct istream {};\n"
            + "  static istream cin;\n"
            + "  static ostream cout;\n"
            + "  static ostream cerr;\n"
            + "  struct string {};\n"
            + "  template<typename T> struct auto_ptr { T* p; };\n"
            + "}\n"
            + "std::ostream& operator<<(std::ostream&, int);\n"
            + "std::ostream& operator<<(std::ostream&, const char*);\n"
            + "std::ostream& operator<<(std::ostream&, long);\n"
            + "std::ostream& operator<<(std::ostream&, wchar_t);\n"
            + "std::istream& operator>>(std::istream&, char*);\n"
            + "std::istream& operator>>(std::istream&, int&);\n"
            + "void* operator new(unsigned long);\n"
            + "void* operator new[](unsigned long);\n"
            + "void  operator delete(void*);\n"
            + "void  operator delete[](void*);\n"
            + "namespace std { template<typename T> struct char_traits {}; }\n"
            + "namespace std { template<typename C, typename T = std::char_traits<C>> struct basic_string { basic_string(const C*); const C* c_str() const; basic_string& operator=(const basic_string&); basic_string& operator=(const C*); }; }\n"
            + "typedef std::basic_string<char> std_string;\n";

    /** Convenience: return the stub that matches the requested
     *  file extension. */
    public static String headerFor(String filename) {
        if (filename == null) return C_HEADER;
        if (filename.endsWith(".cpp") || filename.endsWith(".cc")
                || filename.endsWith(".cxx") || filename.endsWith(".C")) {
            return CPP_HEADER;
        }
        return C_HEADER;
    }

    /** Concatenate the C stub with the user's source so the TAC
     *  builder sees both in one buffer. Useful when the test runner
     *  cannot point the parser at the real {@code testcasesupport}
     *  directory.
     *
     * <p>Also strips any {@code #include "std_testcase.h"},
     * {@code #include "std_testcase_io.h"} and a few other
     * "always present" Juliet includes from the user source so
     * CDT does not complain about unresolved includes. The
     * resulting parse has a coherent view of the helpers
     * (struct types, printLine, etc.) without the full
     * 25 MB main.cpp being brought in.</p>
     */
    public static String withHeader(String userSource, String filename) {
        String stripped = userSource == null ? "" : stripJulietIncludes(userSource);
        return headerFor(filename) + "\n" + stripped;
    }

    /** Strip the {@code #include "..."} lines for the Juliet
     *  helpers the stub header already provides, plus a small
     *  set of system headers that the stub inlines. */
    private static String stripJulietIncludes(String src) {
        return src
                .replaceAll("(?m)^\\s*#\\s*include\\s*\"std_testcase\\.h\"\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*\"std_testcase_io\\.h\"\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*<std_testcase\\.h>\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*<std_testcase_io\\.h>\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*<wchar\\.h>\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*<string>\\s*$", "")
                .replaceAll("(?m)^\\s*#\\s*include\\s*<iostream>\\s*$", "");
    }

    /** Returns true when the local Juliet root is present and
     *  usable. The runners call this to decide whether to fall back
     *  to the inline header. */
    public static boolean julietRootAvailable() {
        java.nio.file.Path root = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcasesupport");
        return java.nio.file.Files.isDirectory(root);
    }

    /** Build a {@code Map<String, String>} of {@code fake path →
     *  content} entries suitable for the CDT
     *  {@code IncludeFileContentProvider} integration when the real
     *  Juliet root is missing. Provided for future use; current
     *  runners prepend the header text directly. */
    public static Map<String, String> fakeIncludeMap() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("std_testcase.h", C_HEADER);
        m.put("std_testcase_io.h", C_HEADER);
        m.put("std_testcase_io.cpp", CPP_HEADER);
        return m;
    }

    /**
     * Returns the on-disk include paths the CDT parser should
     * use for a Juliet test. Combines the {@code testcasesupport}
     * directory (where {@code std_testcase.h} and the
     * {@code printLine} / {@code printIntLine} helpers live)
     * with the CWE root (so a Juliet test that includes
     * {@code "CWE401_..."} siblings resolves). Returns an
     * empty list when the Juliet root is not on disk.
     */
    public static java.util.List<String> julietIncludePaths() {
        java.util.List<String> paths = new java.util.ArrayList<>();
        java.nio.file.Path root = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C");
        if (java.nio.file.Files.isDirectory(root)) {
            paths.add(root.toString());                     // C/ (CWE dirs)
            java.nio.file.Path support = root.resolve("testcasesupport");
            if (java.nio.file.Files.isDirectory(support)) {
                paths.add(support.toString());
            }
        }
        return paths;
    }
}
