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
package io.github.maijunsec.fathom.clang.sidecar;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One parse request for the Clang sidecar.
 *
 * @param file      absolute path of the translation unit's main file
 * @param args      extra Clang command-line arguments (e.g. {@code -std=c11})
 * @param defines   preprocessor macros ({@code name -> value}, value may be null)
 * @param includes  include directories, passed to Clang as {@code -I}
 * @param language  {@code "c"} or {@code "c++"}
 */
public record ClangRequest(String file,
                            List<String> args,
                            Map<String, String> defines,
                            List<String> includes,
                            String language) {

    public ClangRequest {
        args = args == null ? List.of() : List.copyOf(args);
        includes = includes == null ? List.of() : List.copyOf(includes);
        defines = defines == null ? Map.of() : new LinkedHashMap<>(defines);
        language = (language == null || language.isEmpty()) ? "c" : language;
    }

    /** A request for {@code file} with no extra options. */
    public static ClangRequest of(String file, String language) {
        return new ClangRequest(file, List.of(), Map.of(), List.of(), language);
    }

    /** A copy of this request with a different argument list. */
    public ClangRequest withArgs(List<String> newArgs) {
        return new ClangRequest(file, newArgs, defines, includes, language);
    }

    /** A copy of this request with additional include directories. */
    public ClangRequest withIncludes(List<String> extra) {
        List<String> merged = new ArrayList<>(includes);
        merged.addAll(extra);
        return new ClangRequest(file, args, defines, merged, language);
    }

    /** A copy of this request with additional macros. */
    public ClangRequest withDefines(Map<String, String> extra) {
        Map<String, String> merged = new LinkedHashMap<>(defines);
        merged.putAll(extra);
        return new ClangRequest(file, args, merged, includes, language);
    }
}
