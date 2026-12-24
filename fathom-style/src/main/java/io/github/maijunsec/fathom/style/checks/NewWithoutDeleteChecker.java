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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "new-without-delete".
 *
 * <p>Detects: an allocation whose result is never released.</p>
 *
 * <p>Two shapes are reported. The first is an allocation whose result is
 * thrown away - it is the whole expression of a statement, or it is passed
 * as an argument, so nothing holds the pointer and nothing can release the
 * memory. The second is a local pointer that is initialised from an
 * allocation and is never deleted in the same function.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the allocation expression. The second shape
 * needs the enclosing function: the local pointer is looked up in the
 * declarations of that function and the function is searched for a
 * deallocation of it. Nothing is carried across functions, so a pointer
 * that is stored into a member, returned, or passed to another function is
 * not reported.</p>
 */
public final class NewWithoutDeleteChecker extends AbstractStyleCheck {

    public NewWithoutDeleteChecker() {
        super("new-without-delete", "allocation whose result is never deleted",
                REQUIRED, ICPPASTNewExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTNewExpression alloc)) return;
        IASTNode parent = alloc.getParent();
        if (parent == null) return;
        if (parent instanceof org.eclipse.cdt.core.dom.ast.IASTExpressionStatement) {
            flag(ctx, alloc, "the allocated memory is discarded");
            return;
        }
        if (parent instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression) {
            flag(ctx, alloc, "the allocated memory is passed away without being stored");
            return;
        }
        if (!(parent instanceof IASTInitializer init)) return;
        IASTFunctionDefinition fn = enclosingFunction(alloc);
        if (fn == null) return;               // a namespace-scope initialiser
        org.eclipse.cdt.core.dom.ast.IASTDeclarator declarator = declaratorOf(init);
        if (declarator == null) return;
        if (!isPointer(declarator)) return;
        String name = declaratorName(declarator);
        if (name == null) return;
        if (isDeletedIn(fn, name)) return;
        flag(ctx, alloc, "pointer '" + name + "' is allocated with new and never deleted");
    }

    /** The declarator an initialiser belongs to. */
    private static org.eclipse.cdt.core.dom.ast.IASTDeclarator declaratorOf(
            IASTInitializer init) {
        IASTNode parent = init.getParent();
        if (parent instanceof org.eclipse.cdt.core.dom.ast.IASTDeclarator d) return d;
        return null;
    }

    /** Whether a declarator declares a pointer. */
    private static boolean isPointer(org.eclipse.cdt.core.dom.ast.IASTDeclarator declarator) {
        return declarator.getPointerOperators() != null
                && declarator.getPointerOperators().length > 0;
    }

    /** The name a declarator declares. */
    private static String declaratorName(
            org.eclipse.cdt.core.dom.ast.IASTDeclarator declarator) {
        if (declarator.getName() == null) return null;
        String raw = declarator.getName().getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        return raw.isEmpty() ? null : raw;
    }

    /** Whether the function deletes the named pointer somewhere. */
    private static boolean isDeletedIn(IASTFunctionDefinition fn, String name) {
        for (IASTNode child : fn.getChildren()) {
            if (child == null) continue;
            if (containsDelete(child, name)) return true;
        }
        return false;
    }

    /** Whether a subtree deletes the named pointer. */
    private static boolean containsDelete(IASTNode node, String name) {
        if (node instanceof ICPPASTDeleteExpression del) {
            if (del.getOperand() instanceof IASTIdExpression id && id.getName() != null) {
                String raw = id.getName().getRawSignature();
                if (raw != null && raw.trim().equals(name)) return true;
            }
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            if (containsDelete(kid, name)) return true;
        }
        return false;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
