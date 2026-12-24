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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "relative-include".
 *
 * <p>Detects: an include that names a path rather than a file - a quoted
 * include whose target carries a directory, such as
 * {@code #include "util/parser.h"}.</p>
 *
 * <p>A quoted include without a directory is resolved next to the file
 * that includes it, so the reader can find it by looking at the file
 * system. A quoted include with a directory is resolved through the
 * include search path of the build, so the same source resolves to
 * different headers depending on the order of the {@code -I} options.</p>
 */
public final class RelativeIncludeChecker extends AbstractStyleCheck {

    public RelativeIncludeChecker() {
        super("relative-include", "include with a relative path",
              ADVISORY, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement include)) return;
        if (include.isSystemInclude()) return;
        String path = pathOf(include);
        if (path == null) return;
        if (path.indexOf('/') < 0 && path.indexOf('\\') < 0) return;
        flag(ctx, node, "include with a relative path: " + path);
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
}
