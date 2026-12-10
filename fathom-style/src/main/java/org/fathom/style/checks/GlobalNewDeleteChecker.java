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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "global-new-delete".
 *
 * <p>Detects: a global replacement of the allocation or the deallocation
 * function.</p>
 *
 * <p>A namespace-scope {@code operator new} or {@code operator delete}
 * replaces the allocation function for the whole program, including the
 * allocations of the standard library and of third-party code. That is a
 * global decision made in one translation unit, and it is the reason the
 * replacement is usually made a member of a single class instead.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because the replacement is often only declared. It fires when
 * the function is an {@code operator new} or an {@code operator delete} that
 * is declared at namespace scope - that is, when the function is not a
 * member of a class. A replacement that lives in a class is left alone.</p>
 */
public final class GlobalNewDeleteChecker extends AbstractStyleCheck {

    /** The prefix of the operator name that marks an allocation function. */
    private static final String NEW_OPERATOR = "operator new";
    /** The prefix of the operator name that marks a deallocation function. */
    private static final String DELETE_OPERATOR = "operator delete";

    public GlobalNewDeleteChecker() {
        super("global-new-delete", "global operator new or operator delete",
                ADVISORY, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), fn, ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration sd)) return;
            check(decl, sd, ctx);
        }
    }

    /** Checks one function declaration. */
    private void check(IASTFunctionDeclarator decl, IASTNode owner, StyleContext ctx) {
        if (decl == null) return;
        IASTName name = decl.getName();
        if (name == null) return;
        String raw = name.getRawSignature();
        if (raw == null) return;
        raw = raw.trim();
        boolean isNew = raw.startsWith(NEW_OPERATOR);
        boolean isDelete = raw.startsWith(DELETE_OPERATOR);
        if (!isNew && !isDelete) return;
        if (enclosingClass(owner) != null) return;   // a class member, not a global
        flag(ctx, decl, "global " + (isNew ? "operator new" : "operator delete")
                + " replacement: '" + raw + "'");
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static IASTCompositeTypeSpecifier enclosingClass(IASTNode node) {
        if (node == null) return null;
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) {
                return spec;
            }
        }
        return null;
    }
}
