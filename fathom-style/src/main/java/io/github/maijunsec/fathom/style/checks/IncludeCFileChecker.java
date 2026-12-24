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
package io.github.maijunsec.fathom.style.checks;

import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;
import org.eclipse.cdt.core.parser.ParserLanguage;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "include-c-file".
 *
 * <p>Detects: an include of a standard C header from C++ code - an
 * {@code #include <stdio.h>} in a translation unit that is compiled as
 * C++.</p>
 *
 * <p>The C++ standard library provides its own headers for the C library
 * ({@code <cstdio>} rather than {@code <stdio.h>}), and those headers add
 * the namespace the C++ library is built on. Pulling the C header into a
 * C++ translation unit therefore gives the C declarations, which are not
 * the ones the C++ library documents.</p>
 *
 * <p>Only the standard C headers are reported. A project header that
 * happens to end in {@code .h} may well be a C++ header, and nothing in
 * the translation unit says otherwise.</p>
 */
public final class IncludeCFileChecker extends AbstractStyleCheck {

    /** The headers the C standard library defines. */
    private static final Set<String> C_HEADERS = Set.of(
            "assert.h", "complex.h", "ctype.h", "errno.h", "fenv.h", "float.h",
            "inttypes.h", "iso646.h", "limits.h", "locale.h", "math.h",
            "setjmp.h", "signal.h", "stdalign.h", "stdarg.h", "stdatomic.h",
            "stdbool.h", "stddef.h", "stdint.h", "stdio.h", "stdlib.h",
            "stdnoreturn.h", "string.h", "tgmath.h", "threads.h", "time.h",
            "uchar.h", "wchar.h", "wctype.h");

    public IncludeCFileChecker() {
        super("include-c-file", "include of a C header from C++ code",
              ADVISORY, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement include)) return;
        if (!isCpp(ctx)) return;
        if (!include.isSystemInclude()) return;
        String path = pathOf(include);
        if (path == null) return;
        String name = fileNameOf(path);
        if (!C_HEADERS.contains(name)) return;
        flag(ctx, node, "include of the C header " + name
                + " in C++ code: use the matching <c...> header instead");
    }

    /** Whether the translation unit is compiled as C++. */
    private static boolean isCpp(StyleContext ctx) {
        try {
            ParserLanguage language = ctx.unit() == null
                    ? null : ctx.unit().getParserLanguage();
            return language != null && language.isCPP();
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** The path the include names, or {@code null} when it names none. */
    private static String pathOf(IASTPreprocessorIncludeStatement include) {
        try {
            String path = include.getName() == null
                    ? null : include.getName().toString();
            return path == null || path.isBlank() ? null : path;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** The last segment of a path, in lower case. */
    private static String fileNameOf(String path) {
        int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        String name = slash < 0 ? path : path.substring(slash + 1);
        return name.toLowerCase(Locale.ROOT);
    }
}
