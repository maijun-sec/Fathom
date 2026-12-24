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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "global-variable".
 *
 * <p>Detects: a mutable variable with global storage duration.</p>
 *
 * <p>Two shapes are reported:</p>
 * <ul>
 *   <li>a variable declared at namespace scope whose type is not
 *       const-qualified - it can be changed by any translation unit that
 *       sees the declaration;</li>
 *   <li>a {@code static} local variable - it has static storage duration, so
 *       it is global state that lives under a local name and survives
 *       across calls.</li>
 * </ul>
 *
 * <p>Const-qualified variables, constants and function declarations are not
 * reported: they are not mutable state.</p>
 */
public final class GlobalVariableChecker extends AbstractStyleCheck {

    public GlobalVariableChecker() {
        super("global-variable", "mutable global variable",
              REQUIRED, IASTSimpleDeclaration.class, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration decl) {
            if (!atNamespaceScope(decl)) return;
            if (isMutableVariable(decl)) {
                flag(ctx, decl, "mutable global variable");
            }
        } else if (node instanceof IASTFunctionDefinition fn) {
            IASTNode body = fn.getBody();
            if (body != null) {
                reportStaticLocals(body, ctx);
            }
        }
    }

    /**
     * Reports every {@code static} local variable in the subtree: it has
     * static storage duration even though it is written like a local.
     */
    private void reportStaticLocals(IASTNode node, StyleContext ctx) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTSimpleDeclaration decl) {
                IASTDeclSpecifier spec = decl.getDeclSpecifier();
                if (spec != null
                        && spec.getStorageClass() == IASTDeclSpecifier.sc_static
                        && isMutableVariable(decl)) {
                    flag(ctx, decl, "mutable global variable (static storage duration)");
                }
            }
            reportStaticLocals(child, ctx);
        }
    }

    /** Whether the declaration introduces a variable that can be modified. */
    private static boolean isMutableVariable(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return false;
        if (spec.getStorageClass() == IASTDeclSpecifier.sc_typedef) return false;
        if (spec.isConst()) return false;
        if (spec instanceof ICPPASTDeclSpecifier cpp && cpp.isConstexpr()) return false;
        IASTDeclarator[] declarators = decl.getDeclarators();
        if (declarators.length == 0) return false;
        for (IASTDeclarator d : declarators) {
            if (d instanceof IASTFunctionDeclarator) return false;
        }
        return true;
    }

    /** Whether the node sits directly in a namespace (or translation unit) scope. */
    private static boolean atNamespaceScope(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof org.eclipse.cdt.core.dom.ast.IASTCompoundStatement
                    || cur instanceof IASTFunctionDefinition
                    || cur instanceof org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier) {
                return false;
            }
        }
        return true;
    }
}
