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

import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfdefStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfndefStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "ifdef-in-implementation".
 *
 * <p>Detects: conditional compilation in an implementation file - an
 * {@code #if}, {@code #ifdef} or {@code #ifndef} directive in a file that
 * is a source file rather than a header.</p>
 *
 * <p>A header carries the conditional compilation that belongs to it: the
 * include guard and the feature switches the header supports. A source
 * file that does the same hides a build-dependent decision in the middle
 * of the implementation, where the reader has to know which configuration
 * the file was compiled for before the code makes sense.</p>
 */
public final class IfdefInImplementationChecker extends AbstractStyleCheck {

    public IfdefInImplementationChecker() {
        super("ifdef-in-implementation",
              "conditional compilation in an implementation file",
              ADVISORY,
              IASTPreprocessorIfdefStatement.class,
              IASTPreprocessorIfndefStatement.class,
              IASTPreprocessorIfStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIfdefStatement
                || node instanceof IASTPreprocessorIfndefStatement
                || node instanceof IASTPreprocessorIfStatement)) {
            return;
        }
        if (!isImplementationFile(node, ctx)) return;
        flag(ctx, node, "conditional compilation in an implementation file: "
                + StyleContext.textOf(node));
    }

    /** Whether the node comes from a source file rather than from a header. */
    private static boolean isImplementationFile(IASTNode node, StyleContext ctx) {
        String name = fileNameOf(node, ctx);
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".c") || lower.endsWith(".cc") || lower.endsWith(".cpp")
                || lower.endsWith(".cxx") || lower.endsWith(".c++");
    }

    /**
     * The name of the file the node came from.
     *
     * <p>The context carries the file name in production. When it does not
     * (the test harness uses a placeholder), the node's own file location
     * carries the name the source was parsed under.</p>
     */
    private static String fileNameOf(IASTNode node, StyleContext ctx) {
        String name = ctx.file();
        if (name != null && !name.isBlank() && !name.startsWith("<")) return name;
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location != null && location.getFileName() != null) {
                return location.getFileName();
            }
        } catch (UnsupportedOperationException ex) {
            // a synthesized node carries no location
        }
        return name;
    }
}
