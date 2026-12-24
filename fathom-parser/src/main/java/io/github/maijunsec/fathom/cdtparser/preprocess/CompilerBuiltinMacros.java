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
package io.github.maijunsec.fathom.cdtparser.preprocess;

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * R28: Centrally maintains builtin macro dictionaries for the three major
 * compilers (gcc / clang / msvc) plus C standard library header macros.
 *
 * <p>History: {@code TacDemo.standardMacros()} had only 30+ macros and was
 * scattered in the demo entry point; this class centralizes management of all
 * macros that are "almost certainly present in any C/C++ implementation".
 *
 * <p>Design goals:
 * <ul>
 *   <li><b>Coverage</b>: all of C89 / C99 / C11 / C17 / C23 standards
 *       (limits / stdint / stdbool / stddef); key macros from
 *       C++11/14/17/20/23; gcc / clang / msvc platform identification macros
 *       and compiler version macros; common attribute / builtin / offsetof /
 *       NULL macros.</li>
 *   <li><b>Extensible</b>: exposed as a {@code Map} so callers can append
 *       custom macros without breaking the contract.</li>
 *   <li><b>Conservative</b>: all values are given in the form "as defined
 *       by the standard, independent of target variant"; platform-specific
 *       size / endianness is only filled in for the most common
 *       x86_64 linux; other targets should be appended by callers after
 *       {@link #defaults()}.</li>
 *   <li><b>Zero dependencies</b>: pure JDK Map, convenient to feed directly
 *       into CDT's {@code ScannerInfo} at the {@code TacBuilder.parse(...)}
 *       entry point.</li>
 * </ul>
 *
 * <p>Naming style follows the existing {@code BuiltinMacros.UNIVERSAL} (in
 * the {@code io.github.maijunsec.fathom.cdtparser.compiledb} package), but this class is the
 * single source of truth for the TAC translation phase, merged in by
 * {@code TacDemo} / {@code TacBuilder} before parsing.
 *
 * @since R28
 */
public final class CompilerBuiltinMacros {

    private CompilerBuiltinMacros() {}

    /**
     * Universal builtin macros: g++/clang++ define these on any platform
     * and under any std.
     *
     * <p>Endianness, sizeof, and other target-related items are placed in
     * platform presets like {@link #x86_64Linux()}. {@link #defaults()} does
     * not include these to avoid misleading the caller.
     */
    public static final Map<String, String> UNIVERSAL;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        // --- language / standard ---
        m.put("__cplusplus", "201703L"); // C++17 by default
        m.put("__STDC_HOSTED__", "1");
        m.put("__STDC__", "1");
        m.put("__STDC_VERSION__", "201710L"); // C17
        // --- gcc / g++ universal (conservative 4.x, avoid "too new" assumption) ---
        m.put("__GNUC__", "4");
        m.put("__GNUC_MINOR__", "2");
        m.put("__GNUC_PATCHLEVEL__", "1");
        m.put("__GNUG__", "4");
        m.put("__GXX_ABI_VERSION", "1002");
        m.put("__llvm__", "1"); // clang self-reports __llvm__=1
        // --- compiler version placeholders (real version is overridden by the caller) ---
        m.put("__clang__", "1");
        m.put("__clang_major__", "16");
        m.put("__clang_minor__", "0");
        m.put("__clang_patchlevel__", "0");
        m.put("__clang_version__", "\"16.0.0\"");
        // --- common boolean / null ---
        m.put("NULL", "((void*)0)");
        m.put("nullptr", "nullptr");
        m.put("true", "1");
        m.put("false", "0");
        // --- compiler location ---
        m.put("__FILE__", "\"<unknown>\"");
        m.put("__LINE__", "0");
        m.put("__func__", "\"<unknown>\"");
        m.put("__FUNCTION__", "\"<unknown>\"");
        m.put("__PRETTY_FUNCTION__", "\"<unknown>\"");
        m.put("__DATE__", "\"<unknown>\"");
        m.put("__TIME__", "\"<unknown>\"");
        m.put("__TIMESTAMP__", "\"<unknown>\"");
        // --- assert / unreachable ---
        m.put("assert", "(void)0"); // simplification: usually disabled in real projects
        m.put("static_assert", "_Static_assert");
        m.put("_Static_assert", "_Static_assert");
        m.put("unreachable", "__builtin_unreachable()");
        m.put("__builtin_unreachable", "__builtin_unreachable()");
        m.put("__builtin_trap", "__builtin_trap()");
        m.put("__builtin_expect", "__builtin_expect");
        m.put("__builtin_constant_p", "__builtin_constant_p");
        m.put("__builtin_offsetof", "__builtin_offsetof");
        m.put("offsetof", "__builtin_offsetof");
        // --- attribute placeholder (CDT does not parse; function-like macros not expanded) ---
        m.put("__attribute__", "");
        m.put("__packed__", "");
        m.put("__aligned__", "");
        // --- compatibility preprocessor macros for C++ keywords (in the standard but not necessarily recognized by CDT) ---
        m.put("noreturn", "[[noreturn]]");
        m.put("deprecated", "[[deprecated]]");
        m.put("fallthrough", "[[fallthrough]]");
        m.put("nodiscard", "[[nodiscard]]");
        UNIVERSAL = Collections.unmodifiableMap(m);
    }

    /**
     * &lt;limits.h&gt; MIN/MAX for all CHAR/SHRT/INT/LONG/LLONG/Uxxx,
     * compatible with C89/C99/C11/C17/C23.
     *
     * <p>Signed values use two's complement; unsigned uses the same-width MAX
     * (MIN is always 0).
     */
    public static final Map<String, String> LIMITS;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        // char (assume signed char; C implementation may differ)
        m.put("CHAR_BIT", "8");
        m.put("SCHAR_MAX", "127");
        m.put("SCHAR_MIN", "(-127 - 1)");
        m.put("CHAR_MAX", "127");
        m.put("CHAR_MIN", "(-127 - 1)");
        m.put("UCHAR_MAX", "255");
        // short
        m.put("SHRT_MAX", "32767");
        m.put("SHRT_MIN", "(-32767 - 1)");
        m.put("USHRT_MAX", "65535");
        // int
        m.put("INT_MAX", "2147483647");
        m.put("INT_MIN", "(-2147483647 - 1)");
        m.put("UINT_MAX", "4294967295U");
        // long (x86_64 Linux LP64: long = 8 bytes)
        m.put("LONG_MAX", "9223372036854775807L");
        m.put("LONG_MIN", "(-9223372036854775807L - 1)");
        m.put("ULONG_MAX", "18446744073709551615UL");
        // long long
        m.put("LLONG_MAX", "9223372036854775807LL");
        m.put("LLONG_MIN", "(-9223372036854775807LL - 1)");
        m.put("ULLONG_MAX", "18446744073709551615ULL");
        // C99 additions
        m.put("MB_LEN_MAX", "16");
        // C23 additions
        m.put("BOOL_MAX", "1");
        m.put("BOOL_WIDTH", "1");
        LIMITS = Collections.unmodifiableMap(m);
    }

    /**
     * All INT*_MIN/MAX/UINT*_MAX in &lt;stdint.h&gt; + &lt;inttypes.h&gt;.
     */
    public static final Map<String, String> STDINT;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        // int8
        m.put("INT8_MAX", "127");
        m.put("INT8_MIN", "(-127 - 1)");
        m.put("UINT8_MAX", "255");
        // int16
        m.put("INT16_MAX", "32767");
        m.put("INT16_MIN", "(-32767 - 1)");
        m.put("UINT16_MAX", "65535");
        // int32
        m.put("INT32_MAX", "2147483647");
        m.put("INT32_MIN", "(-2147483647 - 1)");
        m.put("UINT32_MAX", "4294967295U");
        // int64
        m.put("INT64_MAX", "9223372036854775807LL");
        m.put("INT64_MIN", "(-9223372036854775807LL - 1)");
        m.put("UINT64_MAX", "18446744073709551615ULL");
        // int_leastN / int_fastN (conservatively use the corresponding width)
        for (String n : new String[]{"8", "16", "32", "64"}) {
            m.put("INT_LEAST" + n + "_MAX", m.get("INT" + n + "_MAX"));
            m.put("INT_LEAST" + n + "_MIN", m.get("INT" + n + "_MIN"));
            m.put("UINT_LEAST" + n + "_MAX", m.get("UINT" + n + "_MAX"));
            m.put("INT_FAST" + n + "_MAX", m.get("INT" + n + "_MAX"));
            m.put("INT_FAST" + n + "_MIN", m.get("INT" + n + "_MIN"));
            m.put("UINT_FAST" + n + "_MAX", m.get("UINT" + n + "_MAX"));
        }
        // intmax / intptr
        m.put("INTMAX_MAX", "9223372036854775807LL");
        m.put("INTMAX_MIN", "(-9223372036854775807LL - 1)");
        m.put("UINTMAX_MAX", "18446744073709551615ULL");
        m.put("INTPTR_MAX", "9223372036854775807L");
        m.put("INTPTR_MIN", "(-9223372036854775807L - 1)");
        m.put("UINTPTR_MAX", "18446744073709551615UL");
        // SIZE_MAX / PTRDIFF_MIN/MAX / SIG_ATOMIC / WINT
        m.put("SIZE_MAX", "18446744073709551615ULL");
        m.put("PTRDIFF_MAX", "9223372036854775807L");
        m.put("PTRDIFF_MIN", "(-9223372036854775807L - 1)");
        m.put("SIG_ATOMIC_MAX", "2147483647");
        m.put("SIG_ATOMIC_MIN", "(-2147483647 - 1)");
        m.put("WINT_MAX", "4294967295U");
        m.put("WINT_MIN", "0U");
        // R110: <inttypes.h> PRId/SCNd length-modifier macros. The
        // C99 standard defines these as object-like macros
        // expanding to the appropriate d / ld / lld string
        // literal for the platform. Without these in the builtin
        // map the R86 macro expander leaves them unexpanded, the
        // CDT parser then sees "%" SCNd64 (an invalid token
        // sequence) and produces a CPPASTProblemStatement for
        // the fscanf / printf call, which the StatementTranslator
        // drops as "unhandled statement". The downstream effect:
        // the CWE-191 int64_t_fscanf family lost 173 FN in the
        // R107 / R108 / R109 baseline because the fscanf Call
        // was missing from the IR (R98 propagation then handed
        // the helper the pre-taint data = 0 instead of an
        // unconstrained value). The values below match the
        // x86_64 Linux LP64 conventions used by the Juliet suite
        // (which is what CompilerBuiltinMacros.X86_64_LINUX
        // declares for sizeof / endianness); a different
        // platform preset would supply different values.
        m.put("PRId8",   "\"hhd\"");
        m.put("PRId16",  "\"hd\"");
        m.put("PRId32",  "\"d\"");
        m.put("PRId64",  "\"ld\"");
        m.put("PRIdLEAST8",  "\"hhd\"");
        m.put("PRIdLEAST16", "\"hd\"");
        m.put("PRIdLEAST32", "\"d\"");
        m.put("PRIdLEAST64", "\"ld\"");
        m.put("PRIdFAST8",   "\"hhd\"");
        m.put("PRIdFAST16",  "\"hd\"");
        m.put("PRIdFAST32",  "\"d\"");
        m.put("PRIdFAST64",  "\"ld\"");
        m.put("PRIdMAX",  "\"ld\"");
        m.put("PRIdPTR",  "\"ld\"");
        m.put("SCNd8",   "\"hhd\"");
        m.put("SCNd16",  "\"hd\"");
        m.put("SCNd32",  "\"d\"");
        m.put("SCNd64",  "\"ld\"");
        m.put("SCNdLEAST8",  "\"hhd\"");
        m.put("SCNdLEAST16", "\"hd\"");
        m.put("SCNdLEAST32", "\"d\"");
        m.put("SCNdLEAST64", "\"ld\"");
        m.put("SCNdFAST8",   "\"hhd\"");
        m.put("SCNdFAST16",  "\"hd\"");
        m.put("SCNdFAST32",  "\"d\"");
        m.put("SCNdFAST64",  "\"ld\"");
        m.put("SCNdMAX",  "\"ld\"");
        m.put("SCNdPTR",  "\"ld\"");
        // Unsigned / hex / octal variants follow the same
        // length pattern; covering the decimal set above is
        // sufficient for the Juliet test runner, but adding
        // the full set is cheap.
        m.put("PRIo8",   "\"hho\""); m.put("SCNo8",   "\"hho\"");
        m.put("PRIo16",  "\"ho\"");  m.put("SCNo16",  "\"ho\"");
        m.put("PRIo32",  "\"o\"");   m.put("SCNo32",  "\"o\"");
        m.put("PRIo64",  "\"lo\"");  m.put("SCNo64",  "\"lo\"");
        m.put("PRIu8",   "\"hhu\""); m.put("SCNu8",   "\"hhu\"");
        m.put("PRIu16",  "\"hu\"");  m.put("SCNu16",  "\"hu\"");
        m.put("PRIu32",  "\"u\"");   m.put("SCNu32",  "\"u\"");
        m.put("PRIu64",  "\"lu\"");  m.put("SCNu64",  "\"lu\"");
        m.put("PRIx8",   "\"hhx\""); m.put("SCNx8",   "\"hhx\"");
        m.put("PRIx16",  "\"hx\"");  m.put("SCNx16",  "\"hx\"");
        m.put("PRIx32",  "\"x\"");   m.put("SCNx32",  "\"x\"");
        m.put("PRIx64",  "\"lx\"");  m.put("SCNx64",  "\"lx\"");
        m.put("PRIX8",   "\"hhX\""); m.put("SCNX8",   "\"hhX\"");
        m.put("PRIX16",  "\"hX\"");  m.put("SCNX16",  "\"hX\"");
        m.put("PRIX32",  "\"X\"");   m.put("SCNX32",  "\"X\"");
        m.put("PRIX64",  "\"lX\"");  m.put("SCNX64",  "\"lX\"");
        STDINT = Collections.unmodifiableMap(m);
    }

    /**
     * Key definitions from &lt;stdbool.h&gt; (C99+) / &lt;cstddef&gt; (C++).
     * bool/true/false are already in UNIVERSAL.
     */
    public static final Map<String, String> STDBOOL_STDDEF;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("__bool_true_false_are_defined", "1");
        STDBOOL_STDDEF = Collections.unmodifiableMap(m);
    }

    /**
     * &lt;float.h&gt; floating-point limits (double precision).
     */
    public static final Map<String, String> FLOAT;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("FLT_RADIX", "2");
        m.put("FLT_MANT_DIG", "24");
        m.put("DBL_MANT_DIG", "53");
        m.put("LDBL_MANT_DIG", "64");
        m.put("FLT_DIG", "6");
        m.put("DBL_DIG", "15");
        m.put("LDBL_DIG", "18");
        m.put("FLT_EPSILON", "1.19209290e-7F");
        m.put("DBL_EPSILON", "2.2204460492503131e-16");
        m.put("LDBL_EPSILON", "1.08420217248550443401e-19L");
        m.put("FLT_MIN", "1.17549435e-38F");
        m.put("DBL_MIN", "2.2250738585072014e-308");
        m.put("LDBL_MIN", "3.36210314311209350626e-4932L");
        m.put("FLT_MAX", "3.40282347e+38F");
        m.put("DBL_MAX", "1.7976931348623157e+308");
        m.put("LDBL_MAX", "1.18973149535723176502e+4932L");
        m.put("FLT_MIN_EXP", "(-125)");
        m.put("DBL_MIN_EXP", "(-1021)");
        m.put("LDBL_MIN_EXP", "(-16381)");
        m.put("FLT_MIN_10_EXP", "(-37)");
        m.put("DBL_MIN_10_EXP", "(-307)");
        m.put("LDBL_MIN_10_EXP", "(-4931)");
        m.put("FLT_MAX_EXP", "128");
        m.put("DBL_MAX_EXP", "1024");
        m.put("LDBL_MAX_EXP", "16384");
        m.put("FLT_MAX_10_EXP", "38");
        m.put("DBL_MAX_10_EXP", "308");
        m.put("LDBL_MAX_10_EXP", "4932");
        m.put("FLT_ROUNDS", "1");
        m.put("FLT_EVAL_METHOD", "0");
        m.put("DECIMAL_DIG", "21");
        FLOAT = Collections.unmodifiableMap(m);
    }

    /**
     * sizeof / endianness / pointer-width macros for the x86_64 Linux
     * platform. Mainstream Linux 64-bit, macOS, and Windows x64 all use
     * this set.
     */
    public static final Map<String, String> X86_64_LINUX;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("__x86_64__", "1");
        m.put("__linux__", "1");
        m.put("__unix__", "1");
        m.put("__LP64__", "1");
        m.put("_LP64", "1");
        m.put("__SIZEOF_SHORT__", "2");
        m.put("__SIZEOF_INT__", "4");
        m.put("__SIZEOF_LONG__", "8");
        m.put("__SIZEOF_LONG_LONG__", "8");
        m.put("__SIZEOF_POINTER__", "8");
        m.put("__SIZEOF_WCHAR_T__", "4");
        m.put("__SIZEOF_WINT__", "4");
        m.put("__SIZEOF_SIZE_T__", "8");
        m.put("__SIZEOF_PTRDIFF_T__", "8");
        m.put("__BYTE_ORDER__", "1234");
        m.put("__ORDER_LITTLE_ENDIAN__", "1234");
        m.put("__ORDER_BIG_ENDIAN__", "4321");
        m.put("__ORDER_PDP_ENDIAN__", "3412");
        m.put("__FLOAT_WORD_ORDER__", "1234");
        X86_64_LINUX = Collections.unmodifiableMap(m);
    }

    /**
     * Macros for the Windows x64 platform.
     */
    public static final Map<String, String> WIN64;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("_WIN64", "1");
        m.put("_M_X64", "100");
        m.put("_MSC_VER", "1930"); // VS 2022 17.0
        m.put("_MSC_FULL_VER", "193000000");
        m.put("_WIN32", "1");
        m.put("__SIZEOF_SHORT__", "2");
        m.put("__SIZEOF_INT__", "4");
        m.put("__SIZEOF_LONG__", "4"); // LLP64 on Windows
        m.put("__SIZEOF_LONG_LONG__", "8");
        m.put("__SIZEOF_POINTER__", "8");
        m.put("__SIZEOF_WCHAR_T__", "2");
        m.put("__SIZEOF_SIZE_T__", "8");
        m.put("__BYTE_ORDER__", "1234");
        m.put("_MSVC_LANG", "201703L");
        WIN64 = Collections.unmodifiableMap(m);
    }

    /**
     * Returns the default macro dictionary: UNIVERSAL + LIMITS + STDINT +
     * STDBOOL_STDDEF + FLOAT + X86_64_LINUX.
     *
     * <p>When the caller needs other targets (arm, win, riscv), they can
     * {@code putAll} overrides after {@code CompilerBuiltinMacros.defaults()}.
     */
    public static Map<String, String> defaults() {
        Map<String, String> m = new HashMap<>();
        m.putAll(UNIVERSAL);
        m.putAll(LIMITS);
        m.putAll(STDINT);
        m.putAll(STDBOOL_STDDEF);
        m.putAll(FLOAT);
        m.putAll(X86_64_LINUX);
        return m;
    }

    /**
     * Merges {@link #defaults()} with caller-supplied custom macros
     * (user macros take precedence).
     *
     * @param userExtra user-provided extra macros (may be null or empty)
     * @return the merged mutable Map
     */
    public static Map<String, String> withUserExtras(Map<String, String> userExtra) {
        Map<String, String> m = defaults();
        if (userExtra != null) m.putAll(userExtra);
        return m;
    }
}
