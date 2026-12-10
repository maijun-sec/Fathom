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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "identifier-leading-underscore".
 *
 * <p>Detects: a declared identifier whose name starts with an
 * underscore.</p>
 *
 * <p>An underscore at the start of a name is reserved for the
 * implementation, so a name that uses it can collide with a name the
 * compiler or the standard library introduces.</p>
 *
 * <p>Only the names that introduce a declaration are reported; a use of
 * an identifier is not a new name. The narrower rule that reports only
 * the reserved forms is {@code identifier-reserved-word}.</p>
 */
public final class IdentifierLeadingUnderscoreChecker extends AbstractStyleCheck {

    public IdentifierLeadingUnderscoreChecker() {
        super("identifier-leading-underscore", "identifier starts with an underscore",
              REQUIRED, IASTName.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration simple) {
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                IASTName name = declarator.getName();
                if (name == null) continue;
                if (!startsWithUnderscore(name.toString())) continue;
                flag(ctx, name, "identifier starts with an underscore: " + name);
            }
            return;
        }
        if (!(node instanceof IASTName name)) return;
        if (!(name.getParent() instanceof IASTDeclarator)) return;
        if (insideSimpleDeclaration(name)) return;   // already reported
        if (!startsWithUnderscore(name.toString())) return;
        flag(ctx, name, "identifier starts with an underscore: " + name);
    }

    private static boolean startsWithUnderscore(String text) {
        return text != null && !text.isEmpty() && text.charAt(0) == '_';
    }

    /** Whether the node sits inside a simple declaration. */
    private static boolean insideSimpleDeclaration(IASTNode node) {
        for (IASTNode current = node.getParent(); current != null; current = current.getParent()) {
            if (current instanceof IASTSimpleDeclaration) return true;
            if (current instanceof IASTTranslationUnit) return false;
        }
        return false;
    }
}
