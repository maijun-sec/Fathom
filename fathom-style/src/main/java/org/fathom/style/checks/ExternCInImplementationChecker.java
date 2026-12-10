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
package org.fathom.style.checks;

import java.util.Locale;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLinkageSpecification;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "extern-c-in-implementation".
 *
 * <p>Detects: an {@code extern "C"} linkage specification outside a header
 * file.</p>
 *
 * <p>A linkage specification names the linkage of the declarations it
 * encloses. It belongs in the header that declares the interface, so that
 * every user of the header agrees on the linkage. Putting it in an
 * implementation file hides the linkage from the callers.</p>
 */
public final class ExternCInImplementationChecker extends AbstractStyleCheck {

    public ExternCInImplementationChecker() {
        super("extern-c-in-implementation", "extern \"C\" linkage specification outside a header",
              REQUIRED, ICPPASTLinkageSpecification.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTLinkageSpecification spec)) return;
        String file = fileNameOf(node);
        if (file == null) return;
        if (isHeaderFile(file)) return;
        flag(ctx, node, "extern \"C\" linkage specification outside a header file");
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
