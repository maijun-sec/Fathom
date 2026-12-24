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
package io.github.maijunsec.fathom.cdtparser.compiledb;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Default mapping of common clang / gcc compiler builtin pre-defined macros.
 *
 * <p>CDT already injects, via
 * {@code GPPScannerExtensionConfiguration#getAdditionalGNUMacros()},
 * <em>some</em> of the default values (e.g. {@code __GNUC__=4},
 * {@code __GNUG__=4}) and recognizes the language-standard version macro
 * {@code __cplusplus}. However, these values are hardcoded in some CDT
 * snapshot and will not reflect the actual clang version in the user's
 * compile_commands.json.</p>
 *
 * <p>The safe path is to run the compiler once on the build machine:</p>
 * <pre>clang++ -dM -E -x c++ /dev/null -std=c++17</pre>
 * Parse the output (one {@code #define NAME VALUE} per line; some values
 * may span multiple lines) and feed it as the {@code builtinExtra} argument to
 * {@link CompilationDatabaseLoader#toScannerInfo}.
 * {@link #forClang} below provides a useful but imperfect approximation when
 * you cannot shell out to the compiler.</p>
 */
public final class BuiltinMacros {

    private BuiltinMacros() {}

    /**
     * Names that almost every clang / gcc binary defines regardless of version
     * and language. Overridden by values present in the user's
     * compile_commands.json when you supply them via
     * {@code builtinExtra}.
     */
    public static final Map<String, String> UNIVERSAL;
    static {
        Map<String, String> m = new HashMap<>();
        m.put("__STDC_HOSTED__", "1");
        m.put("__GNUC__", "4");        // best-effort; clang's __GNUC__ = 4
        m.put("__GNUC_MINOR__", "2");
        m.put("__GNUC_PATCHLEVEL__", "1");
        m.put("__GNUG__", "4");
        m.put("__GXX_ABI_VERSION", "1002");
        m.put("__llvm__", "1");
        UNIVERSAL = Collections.unmodifiableMap(m);
    }

    /**
     * Build a best-effort builtin-macros map for a clang of the given
     * major.minor version, defaulting to {@code std=c++17} and target
     * {@code x86_64-linux-gnu}.
     *
     * @param clangMajor clang major version (e.g. {@code 16} for clang 16.x.y)
     * @param minor      clang minor version (e.g. {@code 0} for clang 16.0)
     * @param std        language standard, e.g. {@code "c++17"}; may be null
     */
    public static Map<String, String> forClang(int clangMajor, int minor, String std) {
        Map<String, String> m = new HashMap<>(UNIVERSAL);
        m.put("__clang__",           "1");
        m.put("__clang_major__",     Integer.toString(clangMajor));
        m.put("__clang_minor__",     Integer.toString(minor));
        m.put("__clang_patchlevel__","0");
        m.put("__clang_version__",   "\"" + clangMajor + "." + minor + ".0\"");

        // x86_64 Linux defaults; callers should override for other targets.
        m.put("__x86_64__",          "1");
        m.put("__linux__",           "1");
        m.put("__unix__",            "1");
        m.put("__LP64__",            "1");
        m.put("_LP64",               "1");
        m.put("__SIZEOF_SHORT__",    "2");
        m.put("__SIZEOF_INT__",      "4");
        m.put("__SIZEOF_LONG__",     "8");
        m.put("__SIZEOF_LONG_LONG__","8");
        m.put("__SIZEOF_POINTER__",  "8");
        m.put("__SIZEOF_WCHAR_T__",  "4");
        m.put("__SIZEOF_WINT__",     "4");
        m.put("__SIZEOF_SIZE_T__",   "8");

        // std= version. Loader normally sets this, but include here for
        // standalone use.
        if (std != null && !std.isEmpty()) {
            String cxx = CompilationDatabaseLoader.translateStdToCplusplus(std);
            if (cxx != null && !m.containsKey("__cplusplus")) {
                m.put("__cplusplus", cxx);
            }
        }
        return m;
    }

    /**
     * Build a best-effort builtin-macros map for GCC (clang uses the clang
     * preset above). Defaults to {@code std=c++17}.
     */
    public static Map<String, String> forGcc(int major, int minor, int patch, String std) {
        Map<String, String> m = new HashMap<>(UNIVERSAL);
        m.put("__GNUC__",            Integer.toString(major));
        m.put("__GNUC_MINOR__",      Integer.toString(minor));
        m.put("__GNUC_PATCHLEVEL__", Integer.toString(patch));
        m.put("__GNUG__",            Integer.toString(major));
        m.put("__x86_64__",          "1");
        m.put("__linux__",           "1");
        m.put("__unix__",            "1");
        m.put("__SIZEOF_LONG__",     "8");
        if (std != null && !std.isEmpty()) {
            String cxx = CompilationDatabaseLoader.translateStdToCplusplus(std);
            if (cxx != null && !m.containsKey("__cplusplus")) {
                m.put("__cplusplus", cxx);
            }
        }
        return m;
    }
}
