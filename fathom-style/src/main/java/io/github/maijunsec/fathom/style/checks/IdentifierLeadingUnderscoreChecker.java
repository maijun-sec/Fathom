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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "identifier-leading-underscore".
 *
 * <p>Detects: a declared identifier whose name starts with a form the
 * language reserves for the implementation - a double underscore, or an
 * underscore followed by an upper case letter.</p>
 *
 * <p>Such a name can collide with a name the compiler or the standard
 * library introduces, and the collision is not diagnosed: the program
 * simply misbehaves. A single underscore followed by a lower case letter
 * is not reserved, so a name of that form is left alone.</p>
 *
 * <p>Only the names that introduce a declaration are reported; a use of
 * an identifier is not a new name. The rule that reports every name the
 * language reserves, wherever the double underscore sits, is
 * {@code identifier-reserved-word}.</p>
 */
public final class IdentifierLeadingUnderscoreChecker extends AbstractStyleCheck {

    public IdentifierLeadingUnderscoreChecker() {
        super("identifier-leading-underscore", "identifier starts with a reserved form",
              REQUIRED, IASTName.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration simple) {
            for (IASTDeclarator declarator : simple.getDeclarators()) {
                IASTName name = declarator.getName();
                if (name == null) continue;
                if (!isReservedLeadingForm(name.toString())) continue;
                flag(ctx, name, "identifier starts with a reserved form: " + name);
            }
            return;
        }
        if (!(node instanceof IASTName name)) return;
        if (!(name.getParent() instanceof IASTDeclarator)) return;
        if (insideSimpleDeclaration(name)) return;   // already reported
        if (!isReservedLeadingForm(name.toString())) return;
        flag(ctx, name, "identifier starts with a reserved form: " + name);
    }

    /**
     * Whether the name starts with a form the language reserves.
     *
     * <p>The reserved leading forms are a double underscore and an
     * underscore followed by an upper case letter. A single underscore
     * followed by a lower case letter is not reserved.</p>
     */
    private static boolean isReservedLeadingForm(String text) {
        if (text == null || text.isEmpty()) return false;
        if (text.startsWith("__")) return true;
        if (text.charAt(0) != '_' || text.length() < 2) return false;
        char next = text.charAt(1);
        return next >= 'A' && next <= 'Z';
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
