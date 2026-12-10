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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "delete-overload".
 *
 * <p>Detects: a declaration of an overloaded {@code operator delete}.</p>
 *
 * <p>A replacement deallocation function has to be paired with the
 * replacement allocation function of the same class, otherwise objects
 * allocated by one overload are released by another and the pairing is
 * undefined. The rule reports the declaration of the overload.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because the overload is often only declared in the class and
 * defined elsewhere. It fires when the name of the function is an operator
 * name that starts with {@code operator delete}; that covers
 * {@code operator delete} and the array form {@code operator delete[]}.</p>
 */
public final class DeleteOverloadChecker extends AbstractStyleCheck {

    /** The prefix of the operator name that marks a deallocation overload. */
    private static final String DELETE_OPERATOR = "operator delete";

    public DeleteOverloadChecker() {
        super("delete-overload", "overloaded operator delete",
                ADVISORY, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration)) return;
            check(decl, ctx);
        }
    }

    /** Checks one function declaration. */
    private void check(IASTFunctionDeclarator decl, StyleContext ctx) {
        if (decl == null) return;
        IASTName name = decl.getName();
        if (name == null) return;
        String raw = name.getRawSignature();
        if (raw == null) return;
        raw = raw.trim();
        if (!raw.startsWith(DELETE_OPERATOR)) return;
        flag(ctx, decl, "overloaded operator delete: '" + raw + "'");
    }
}
