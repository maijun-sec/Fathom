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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "include-in-source".
 *
 * <p>Detects: an include directive that pulls a source file into another
 * translation unit - {@code #include "helper.c"}.</p>
 *
 * <p>Including a source file compiles its definitions a second time, in
 * the translation unit that includes it. The result is a second copy of
 * every global the file defines, and the link fails on the duplicated
 * symbols, or - worse - the two copies of a state variable end up
 * separate.</p>
 */
public final class IncludeInSourceChecker extends AbstractStyleCheck {

    /** The extensions of an implementation file. */
    private static final String[] SOURCE_EXTENSIONS = {
            ".c", ".cc", ".cpp", ".cxx", ".c++", ".i", ".ii"};

    public IncludeInSourceChecker() {
        super("include-in-source", "include of a source file",
              REQUIRED, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement include)) return;
        String path = pathOf(include);
        if (path == null) return;
        String lower = path.toLowerCase(Locale.ROOT);
        for (String extension : SOURCE_EXTENSIONS) {
            if (lower.endsWith(extension)) {
                flag(ctx, node, "include of the source file " + path
                        + ": a source file must not be included in another"
                        + " translation unit");
                return;
            }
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
}
