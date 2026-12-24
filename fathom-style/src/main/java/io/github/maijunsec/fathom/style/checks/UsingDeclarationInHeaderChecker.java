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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTUsingDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "using-declaration-in-header".
 *
 * <p>Detects: a using-declaration in a header file.</p>
 *
 * <p>A using-declaration in a header brings a name into the scope of every
 * user of the header, so two headers that use the same name for different
 * things collide. The name should be written out, or qualified, at the
 * point of use.</p>
 */
public final class UsingDeclarationInHeaderChecker extends AbstractStyleCheck {

    public UsingDeclarationInHeaderChecker() {
        super("using-declaration-in-header", "using-declaration in a header file",
              REQUIRED, ICPPASTUsingDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTUsingDeclaration declaration)) return;
        String file = fileNameOf(node);
        if (file == null || !isHeaderFile(file)) return;
        flag(ctx, node, "using-declaration in a header file");
    }

    /** The file the node was parsed from, or {@code null} when unknown. */
    private static String fileNameOf(IASTNode node) {
        try {
            if (node.getFileLocation() == null) return null;
            return node.getFileLocation().getFileName();
        } catch (UnsupportedOperationException ex) {
            return null;
        }
    }

    /** Whether the file name has the extension of a header file. */
    private static boolean isHeaderFile(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".h") || lower.endsWith(".hpp") || lower.endsWith(".hh")
                || lower.endsWith(".hxx") || lower.endsWith(".h++");
    }
}
