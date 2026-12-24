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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "struct-implementation-exposed".
 *
 * <p>Detects: a struct or class whose definition appears in a header
 * file.</p>
 *
 * <p>A header that carries the definition of a type exposes the
 * implementation of that type to every user of the header: the layout, the
 * member names and the member types are part of the interface of the
 * header. A header should declare the type and let the implementation file
 * define it, so that the layout can change without changing the header.</p>
 *
 * <p>Only a real definition is reported - a type that is merely declared
 * in the header has no members and exposes nothing.</p>
 */
public final class StructImplementationExposedChecker extends AbstractStyleCheck {

    public StructImplementationExposedChecker() {
        super("struct-implementation-exposed", "struct definition exposed in a header",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        if (spec.getMembers().length == 0) return;
        String file = fileNameOf(node);
        if (file == null || !isHeaderFile(file)) return;
        flag(ctx, node, "struct definition exposed in a header file");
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
        String lower = fileName.toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".h") || lower.endsWith(".hpp") || lower.endsWith(".hh")
                || lower.endsWith(".hxx") || lower.endsWith(".h++");
    }
}
