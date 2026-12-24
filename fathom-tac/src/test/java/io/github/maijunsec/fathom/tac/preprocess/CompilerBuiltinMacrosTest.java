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

import java.util.Map;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.cdtparser.preprocess.CompilerBuiltinMacros;

/**
 * R28 correctness tests for the compiler builtin macro dictionary.
 *
 * <p>Covers: UNIVERSAL / LIMITS / STDINT / FLOAT / X86_64_LINUX / WIN64 / defaults().
 */
class CompilerBuiltinMacrosTest {

    @Test
    void defaultsContainsAllCStandardHeaders() {
        Map<String, String> m = CompilerBuiltinMacros.defaults();
        // <limits.h>
        assertEquals("2147483647", m.get("INT_MAX"));
        assertEquals("(-2147483647 - 1)", m.get("INT_MIN"));
        assertEquals("127", m.get("SCHAR_MAX"));
        assertEquals("(-127 - 1)", m.get("SCHAR_MIN"));
        assertEquals("9223372036854775807LL", m.get("LLONG_MAX"));
        // <stdint.h>
        assertEquals("127", m.get("INT8_MAX"));
        assertEquals("9223372036854775807LL", m.get("INT64_MAX"));
        assertEquals("18446744073709551615ULL", m.get("UINT64_MAX"));
        assertEquals("18446744073709551615ULL", m.get("SIZE_MAX"));
        // <stdbool.h>
        assertEquals("1", m.get("__bool_true_false_are_defined"));
        // <float.h>
        assertEquals("53", m.get("DBL_MANT_DIG"));
        // <stddef.h>
        assertNotNull(m.get("NULL"));
    }

    @Test
    void universalHasCoreCompilerMacros() {
        Map<String, String> m = CompilerBuiltinMacros.UNIVERSAL;
        assertEquals("201703L", m.get("__cplusplus"));
        assertEquals("1", m.get("__STDC_HOSTED__"));
        // clang's __GNUC__ = 4 (conservative, avoid "too new" assumption)
        assertEquals("4", m.get("__GNUC__"));
        assertEquals("1", m.get("__clang__"));
        assertNotNull(m.get("__FILE__"));
        assertNotNull(m.get("__LINE__"));
        assertNotNull(m.get("__DATE__"));
    }

    @Test
    void limitsCoversAllIntegerWidths() {
        Map<String, String> m = CompilerBuiltinMacros.LIMITS;
        // Must cover: signed + unsigned for CHAR/SHRT/INT/LONG/LLONG
        String[] keys = {
            "CHAR_BIT", "SCHAR_MAX", "SCHAR_MIN", "CHAR_MAX", "CHAR_MIN", "UCHAR_MAX",
            "SHRT_MAX", "SHRT_MIN", "USHRT_MAX",
            "INT_MAX", "INT_MIN", "UINT_MAX",
            "LONG_MAX", "LONG_MIN", "ULONG_MAX",
            "LLONG_MAX", "LLONG_MIN", "ULLONG_MAX"
        };
        for (String k : keys) {
            assertNotNull(m.get(k), "missing limits macro: " + k);
        }
    }

    @Test
    void stdintCoversAllFixedWidth() {
        Map<String, String> m = CompilerBuiltinMacros.STDINT;
        for (int width : new int[]{8, 16, 32, 64}) {
            assertNotNull(m.get("INT" + width + "_MAX"));
            assertNotNull(m.get("INT" + width + "_MIN"));
            assertNotNull(m.get("UINT" + width + "_MAX"));
            assertNotNull(m.get("INT_LEAST" + width + "_MAX"));
            assertNotNull(m.get("INT_FAST" + width + "_MAX"));
        }
        assertNotNull(m.get("INTMAX_MAX"));
        assertNotNull(m.get("INTPTR_MAX"));
        assertNotNull(m.get("PTRDIFF_MAX"));
    }

    @Test
    void floatCoversAllStandardConstants() {
        Map<String, String> m = CompilerBuiltinMacros.FLOAT;
        // FLT/DBL/LDBL triples
        for (String prefix : new String[]{"FLT", "DBL", "LDBL"}) {
            assertNotNull(m.get(prefix + "_MANT_DIG"), "missing " + prefix + "_MANT_DIG");
            assertNotNull(m.get(prefix + "_EPSILON"), "missing " + prefix + "_EPSILON");
            assertNotNull(m.get(prefix + "_MIN"), "missing " + prefix + "_MIN");
            assertNotNull(m.get(prefix + "_MAX"), "missing " + prefix + "_MAX");
        }
    }

    @Test
    void x86_64LinuxHasPlatformSpecifics() {
        Map<String, String> m = CompilerBuiltinMacros.X86_64_LINUX;
        assertEquals("1", m.get("__x86_64__"));
        assertEquals("1", m.get("__linux__"));
        assertEquals("1", m.get("__LP64__"));
        assertEquals("8", m.get("__SIZEOF_LONG__"));
        assertEquals("8", m.get("__SIZEOF_POINTER__"));
        assertEquals("1234", m.get("__ORDER_LITTLE_ENDIAN__"));
    }

    @Test
    void win64HasMsvcAndLlp64Semantics() {
        Map<String, String> m = CompilerBuiltinMacros.WIN64;
        assertEquals("1", m.get("_WIN64"));
        assertEquals("100", m.get("_M_X64"));
        assertEquals("4", m.get("__SIZEOF_LONG__")); // LLP64
        assertEquals("2", m.get("__SIZEOF_WCHAR_T__")); // Windows
    }

    @Test
    void withUserExtrasAllowsOverride() {
        Map<String, String> m = CompilerBuiltinMacros.withUserExtras(
                Map.of("INT_MAX", "999", "PROJECT_VERSION", "\"1.2.3\""));
        assertEquals("999", m.get("INT_MAX"));
        assertEquals("\"1.2.3\"", m.get("PROJECT_VERSION"));
    }

    @Test
    void defaultsIsMutable() {
        Map<String, String> m = CompilerBuiltinMacros.defaults();
        m.put("CUSTOM", "1");
        // new instance is unaffected
        Map<String, String> m2 = CompilerBuiltinMacros.defaults();
        assertNull(m2.get("CUSTOM"));
    }
}
