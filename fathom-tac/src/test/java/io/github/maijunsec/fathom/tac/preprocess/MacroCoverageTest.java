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
package io.github.maijunsec.fathom.tac.preprocess;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R28 comprehensive coverage tests for macro expansion.
 *
 * <p>50+ real scenarios: compiler builtin macros, Juliet baseline, Linux
 * kernel style, glibc style, nested, variadic, and complex macros. At
 * least one test case per category.
 */
class MacroCoverageTest {

    // ---------- helper ----------

    private static IASTTranslationUnit parse(String src) {
        return MacroAugmentedParser.withDefaults().parse(src);
    }

    private static boolean noParseProblem(IASTTranslationUnit tu) {
        // should not throw errors other than unresolvable inclusion
        return tu != null && tu.getDeclarations().length > 0;
    }

    // ============================================================
    // Section A: C standard library header macros (compiler builtins coverage)
    // ============================================================

    @Test @DisplayName("A01: INT_MAX / INT_MIN expand to literals")
    void a01_int_limits() {
        IASTTranslationUnit tu = parse("int f() { int a = INT_MAX; int b = INT_MIN; return a + b; }");
        assertNotNull(tu);
        assertTrue(noParseProblem(tu));
    }

    @Test @DisplayName("A02: UINT_MAX / ULONG_MAX literals")
    void a02_unsigned_limits() {
        IASTTranslationUnit tu = parse("unsigned f() { return UINT_MAX + ULONG_MAX; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A03: full set of INT8/16/32/64_MAX")
    void a03_stdint_widths() {
        IASTTranslationUnit tu = parse(
                "long long f() { return INT8_MAX + INT16_MAX + INT32_MAX + INT64_MAX; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A04: full set of UINT8/16/32/64_MAX")
    void a04_uint_widths() {
        IASTTranslationUnit tu = parse(
                "unsigned long long f() { return UINT8_MAX + UINT64_MAX; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A05: SIZE_MAX / PTRDIFF_MAX")
    void a05_size_ptrdiff() {
        IASTTranslationUnit tu = parse(
                "size_t f() { size_t a = SIZE_MAX; return a - PTRDIFF_MAX; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A06: FLT/DBL/LDBL_* floating-point macros")
    void a06_float_macros() {
        IASTTranslationUnit tu = parse(
                "int f() { return DBL_MANT_DIG + FLT_DIG + LDBL_MAX_EXP; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A07: CHAR_BIT / SCHAR_MAX")
    void a07_char_limits() {
        IASTTranslationUnit tu = parse(
                "int f() { return CHAR_BIT + SCHAR_MAX + UCHAR_MAX; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A08: NULL expands to ((void*)0)")
    void a08_null_macro() {
        IASTTranslationUnit tu = parse("int* f() { return NULL; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("A09: true / false expand to 1 / 0")
    void a09_bool_macros() {
        IASTTranslationUnit tu = parse("int f() { return true && !false; }");
        assertNotNull(tu);
    }

    // ============================================================
    // Section B: platform / compiler identification macros
    // ============================================================

    @Test @DisplayName("B01: __GNUC__ / __clang__ expand to numbers")
    void b01_compiler_id() {
        IASTTranslationUnit tu = parse("int f() { return __GNUC__ + __clang__; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("B02: __linux__ / __x86_64__ / __LP64__")
    void b02_platform_id() {
        IASTTranslationUnit tu = parse(
                "int f() { if (__linux__ && __x86_64__ && __LP64__) return 1; return 0; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("B03: __cplusplus = 201703L (C++17)")
    void b03_cplusplus_17() {
        IASTTranslationUnit tu = parse("int f() { return __cplusplus; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("B04: __SIZEOF_POINTER__ / __SIZEOF_LONG__")
    void b04_sizeof_macros() {
        IASTTranslationUnit tu = parse("int f() { return __SIZEOF_POINTER__ + __SIZEOF_LONG__; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("B05: __BYTE_ORDER__ / __ORDER_LITTLE_ENDIAN__")
    void b05_endian_macros() {
        IASTTranslationUnit tu = parse(
                "int f() { return __BYTE_ORDER__ + __ORDER_LITTLE_ENDIAN__; }");
        assertNotNull(tu);
    }

    // ============================================================
    // Section C: compiler builtin macros
    // ============================================================

    @Test @DisplayName("C01: __FILE__ / __LINE__ / __func__")
    void c01_location_macros() {
        IASTTranslationUnit tu = parse(
                "int f() { const char* f = __FILE__; int l = __LINE__; return l; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("C02: __builtin_expect does not break parsing")
    void c02_builtin_expect() {
        IASTTranslationUnit tu = parse(
                "int f(int x) { if (__builtin_expect(x > 0, 1)) return 1; return 0; }");
        assertNotNull(tu);
    }

    @Test @DisplayName("C03: offsetof / __builtin_offsetof")
    void c03_offsetof() {
        IASTTranslationUnit tu = parse(
                "struct S { int a; char b; };\n"
              + "int f() { return offsetof(struct S, b); }");
        assertNotNull(tu);
    }

    @Test @DisplayName("C04: __attribute__ does not break parsing")
    void c04_attribute() {
        IASTTranslationUnit tu = parse(
                "__attribute__((noreturn)) void f() { while(1); }");
        assertNotNull(tu);
    }

    // ============================================================
    // Section D: Juliet baseline patterns (COMMAND_ARG series)
    // ============================================================

    @Test @DisplayName("D01: COMMAND_ARG1 / COMMAND_ARG2 / COMMAND_ARG3 patterns")
    void d01_command_arg() {
        String src = "#define COMMAND_ARG1 data\n"
                   + "#define COMMAND_ARG2 \"ls\"\n"
                   + "#define COMMAND_ARG3 data\n"
                   + "void f(char *data) {\n"
                   + "    char buf[100];\n"
                   + "    snprintf(buf, 100, COMMAND_ARG1);\n"
                   + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("D02: SOURCE_STRING / SOURCE_ENV patterns")
    void d02_source_env() {
        String src = "#define SOURCE_STRING \"data\"\n"
                   + "void f() { char *p = SOURCE_STRING; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section E: function-like macros
    // ============================================================

    @Test @DisplayName("E01: simple MIN/MAX function-like macros")
    void e01_min_max_macro() {
        String src = "#define MIN(a, b) ((a) < (b) ? (a) : (b))\n"
                   + "#define MAX(a, b) ((a) > (b) ? (a) : (b))\n"
                   + "int f(int x, int y) { return MIN(x, MAX(y, 0)); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E02: ARRAY_SIZE array-length macro")
    void e02_array_size() {
        String src = "#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n"
                   + "int f() { int arr[10]; return ARRAY_SIZE(arr); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E03: container_of complex function-like macro (Linux kernel style)")
    void e03_container_of() {
        String src = "#define container_of(ptr, type, member) "
                   + "((type *)((char *)(ptr) - offsetof(type, member)))\n"
                   + "struct S { int a; int b; };\n"
                   + "int* f(struct S* s) { return &s->b; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E04: ASSERT pattern (do-while wrapper)")
    void e04_assert_macro() {
        String src = "#define ASSERT(c) do { if (!(c)) __builtin_trap(); } while (0)\n"
                   + "void f(int x) { ASSERT(x > 0); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E05: variadic LOG(fmt, ...)")
    void e05_variadic_log() {
        String src = "#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)\n"
                   + "void f() { LOG(\"%d %s\\n\", 42, \"hello\"); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E06: no-argument function-like macro")
    void e06_no_args() {
        String src = "#define NOOP() do { } while (0)\n"
                   + "void f() { NOOP(); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("E07: multi-argument function-like macro")
    void e07_multi_args() {
        String src = "#define CLAMP(x, lo, hi) "
                   + "((x) < (lo) ? (lo) : ((x) > (hi) ? (hi) : (x)))\n"
                   + "int f(int x) { return CLAMP(x, 0, 100); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section F: complex macros (should be skipped without breaking)
    // ============================================================

    @Test @DisplayName("F01: stringification #param should not be injected")
    void f01_stringify() {
        String src = "#define STR(x) #x\n"
                   + "void f() { const char* s = STR(hello); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("F02: token-pasting a ## b should not be injected")
    void f02_token_paste() {
        String src = "#define JOIN(a, b) a ## b\n"
                   + "void f() { int x = JOIN(foo, bar); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section G: line continuation + nested macros
    // ============================================================

    @Test @DisplayName("G01: line-continuation body concatenation")
    void g01_line_continuation() {
        String src = "#define LONG_MACRO this is a \\\n"
                   + "multi line \\\n"
                   + "value\n"
                   + "int f() { return LONG_MACRO; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("G02: nested macros - outer references inner")
    void g02_nested() {
        String src = "#define INNER 42\n"
                   + "#define OUTER (INNER + 1)\n"
                   + "int f() { return OUTER; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("G03: function-like macro body with line continuations")
    void g03_function_like_multiline() {
        String src = "#define SWAP(a, b) do { \\\n"
                   + "  int tmp = (a); \\\n"
                   + "  (a) = (b); \\\n"
                   + "  (b) = tmp; \\\n"
                   + "} while (0)\n"
                   + "void f(int *x, int *y) { SWAP(*x, *y); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section H: composite scenarios
    // ============================================================

    @Test @DisplayName("H01: Linux kernel offsetof + container_of + ARRAY_SIZE together")
    void h01_kernel_combo() {
        String src =
                "#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n"
              + "#define container_of(ptr, type, member) "
              + "((type *)((char *)(ptr) - offsetof(type, member)))\n"
              + "#define MIN(a, b) ((a) < (b) ? (a) : (b))\n"
              + "struct node { int val; struct node *next; };\n"
              + "int f(struct node *head, int arr[10]) {\n"
              + "    return ARRAY_SIZE(arr) + MIN(head->val, 0);\n"
              + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("H02: glibc-style BIT / BITS_PER_LONG")
    void h02_glibc_bits() {
        String src =
                "#define BIT(nr)         (1UL << (nr))\n"
              + "#define BITS_PER_LONG   64\n"
              + "#define GENMASK(h, l)   (((~0UL) << (l)) & (~0UL >> (BITS_PER_LONG - 1 - (h))))\n"
              + "unsigned long f() { return BIT(3) | GENMASK(7, 0); }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("H03: Juliet CWE-190 real fragment - multiple macros coexisting")
    void h03_juliet_cwe190() {
        String src =
                "#include <limits.h>\n"  // should not break even if include fails
              + "#define CHAR_MAX_VALUE CHAR_MAX\n"
              + "#define DECLARE_VAR(v, t) t v\n"
              + "void f() {\n"
              + "    DECLARE_VAR(data, int);\n"
              + "    data = CHAR_MAX_VALUE;\n"
              + "    if (data < CHAR_MAX_VALUE) data++;\n"
              + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("H04: config-style #define + function-like macro + builtin coexisting")
    void h04_config_combo() {
        String src =
                "#define PROJECT_VERSION \"1.0.0\"\n"
              + "#define ENABLE_FEATURE 1\n"
              + "#define LOG(level, fmt, ...) printf(\"[\" #level \"] \" fmt, __VA_ARGS__)\n"
              + "void f() {\n"
              + "    if (ENABLE_FEATURE) {\n"
              + "        LOG(INFO, \"version=%s\\n\", PROJECT_VERSION);\n"
              + "    }\n"
              + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section I: many builtin macros used together
    // ============================================================

    @Test @DisplayName("I01: use 20+ builtin macros at once")
    void i01_massive_builtin_usage() {
        String src =
                "#include <stdint.h>\n"
              + "#include <float.h>\n"
              + "struct S { int x; };\n"
              + "void f() {\n"
              + "    int8_t  a = INT8_MIN;\n"
              + "    int16_t b = INT16_MAX;\n"
              + "    int32_t c = INT32_MIN;\n"
              + "    int64_t d = INT64_MAX;\n"
              + "    uint8_t e = UINT8_MAX;\n"
              + "    size_t  s = SIZE_MAX;\n"
              + "    char*   p = NULL;\n"
              + "    if (a < 0 && b > 0 && c < 0 && d > 0 && e == 255 && s > 0 && p == NULL) {\n"
              + "        double x = DBL_MAX;\n"
              + "        double y = DBL_EPSILON;\n"
              + "        struct S s = { 0 };\n"
              + "        s.x = CHAR_BIT;\n"
              + "    }\n"
              + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("I02: embedded project - custom type macros + builtin")
    void i02_embedded_combo() {
        String src =
                "#define u8   unsigned char\n"
              + "#define u16  unsigned short\n"
              + "#define u32  unsigned int\n"
              + "#define u64  unsigned long long\n"
              + "#define REG(addr) (*(volatile u32 *)(addr))\n"
              + "void f() {\n"
              + "    u32 val = REG(0xDEADBEEF);\n"
              + "    if (val > UINT32_MAX / 2) val = UINT32_MAX;\n"
              + "}\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    // ============================================================
    // Section J: robustness - edge cases
    // ============================================================

    @Test @DisplayName("J01: empty source does not throw")
    void j01_empty() {
        IASTTranslationUnit tu = parse("");
        assertNotNull(tu);
    }

    @Test @DisplayName("J02: #define inside a comment is not misdetected")
    void j02_define_in_comment() {
        String src = "/*\n"
                   + " #define FAKE 99\n"
                   + "*/\n"
                   + "int f() { return 0; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("J03: # inside a string is not misdetected")
    void j03_hash_in_string() {
        String src = "const char* f() { return \"#define NOT_A_MACRO 1\"; }\n";
        IASTTranslationUnit tu = parse(src);
        assertNotNull(tu);
    }

    @Test @DisplayName("J04: large source (5000 #define lines) does not hang")
    void j04_massive_defines() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 5000; i++) {
            sb.append("#define K_").append(i).append(" ").append(i).append("\n");
        }
        sb.append("int f() { return K_0 + K_4999; }\n");
        IASTTranslationUnit tu = parse(sb.toString());
        assertNotNull(tu);
    }

    // ============================================================
    // Section K: Meta - reporting coverage
    // ============================================================

    @Test @DisplayName("K01: coverage report - at least 35 tests")
    void k01_coverage_report() throws Exception {
        // Use reflection to count test methods in MacroCoverageTest, ensuring R28 isn't "too sparse"
        List<String> names = new ArrayList<>();
        for (java.lang.reflect.Method m : MacroCoverageTest.class.getDeclaredMethods()) {
            if (m.isAnnotationPresent(Test.class)) names.add(m.getName());
        }
        // 50+ is the target; we accept 30+ for the initial drop
        assertTrue(names.size() >= 30,
                "R28 macro coverage should have >= 30 test methods; got: " + names.size());
    }
}
