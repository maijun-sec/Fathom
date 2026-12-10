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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "static-at-namespace-scope".
 *
 * <p>Detects: a {@code static} declaration at namespace scope.</p>
 *
 * <p>A file-scope {@code static} gives the object internal linkage, which
 * hides it from every other translation unit and makes the name a
 * per-file secret. It is the C way of saying "private to this file" and is
 * replaced in C++ by an unnamed namespace, which states the intent without
 * changing the name lookup rules for overloads.</p>
 *
 * <p>Only namespace-scope declarations are reported: a {@code static} data
 * member is a class member and a {@code static} local is a local object, so
 * neither is in scope here.</p>
 */
public final class StaticAtNamespaceScopeChecker extends AbstractStyleCheck {

    public StaticAtNamespaceScopeChecker() {
        super("static-at-namespace-scope", "static at namespace scope",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return;
        if (spec.getStorageClass() != IASTDeclSpecifier.sc_static) return;
        if (!atNamespaceScope(decl)) return;
        flag(ctx, decl, "static declaration at namespace scope");
    }

    /**
     * Whether the node sits directly in a namespace (or translation unit)
     * scope - that is, outside every block, function and class body.
     */
    private static boolean atNamespaceScope(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement
                    || cur instanceof IASTFunctionDefinition
                    || cur instanceof IASTCompositeTypeSpecifier) {
                return false;
            }
        }
        return true;
    }
}
