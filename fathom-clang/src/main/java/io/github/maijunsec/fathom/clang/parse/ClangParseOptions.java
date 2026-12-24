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
package io.github.maijunsec.fathom.clang.parse;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Options for the Clang project parser.
 *
 * @param defines          extra preprocessor macros
 * @param includes         extra include directories
 * @param languageStandard the {@code -std=} value to force, or {@code null}
 *                         to keep whatever the compile database says
 * @param parallelism      number of libclang worker processes
 * @param useBuiltinHeaders whether the modeled system headers are put on
 *                         the include path (the PyPI libclang package ships
 *                         no builtin headers at all)
 * @param target            the Clang target triple to force, or {@code null}
 *                         to derive it from each entry's compiler
 *                         (see {@link TargetTriples})
 */
public record ClangParseOptions(Map<String, String> defines,
                                List<Path> includes,
                                String languageStandard,
                                int parallelism,
                                boolean useBuiltinHeaders,
                                String target) {

    public ClangParseOptions {
        defines = defines == null ? Map.of() : new LinkedHashMap<>(defines);
        includes = includes == null ? List.of() : List.copyOf(includes);
        parallelism = Math.max(1, parallelism);
        target = (target == null || target.isBlank()) ? null : target.trim();
    }

    /** The default options: no extra macros, one worker, host target. */
    public static ClangParseOptions defaults() {
        return new ClangParseOptions(Map.of(), List.of(), null, 1, true, null);
    }

    /**
     * The five-argument form, kept for callers that predate the target
     * override: the target is then derived from the compile database.
     */
    public ClangParseOptions(Map<String, String> defines,
                             List<Path> includes,
                             String languageStandard,
                             int parallelism,
                             boolean useBuiltinHeaders) {
        this(defines, includes, languageStandard, parallelism, useBuiltinHeaders, null);
    }

    /**
     * The four-argument form, kept for callers that predate the modeled
     * headers: the model is then switched on.
     */
    public ClangParseOptions(Map<String, String> defines,
                             List<Path> includes,
                             String languageStandard,
                             int parallelism) {
        this(defines, includes, languageStandard, parallelism, true, null);
    }
}
