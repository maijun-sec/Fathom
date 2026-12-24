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
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTryBlockStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "new-no-exc-safety".
 *
 * <p>Detects: a raw allocation whose result is stored in a raw pointer, in a
 * function that has no exception handler.</p>
 *
 * <p>A raw allocation throws when the memory cannot be obtained, and the
 * pointer it returns is not owned by anything that releases it. When the
 * function has no handler, the exception leaves the function and the
 * pointer is never released. The allocation is safe when it is made with
 * the non-throwing form, when it is not stored in a raw pointer, or when the
 * function catches what the allocation can throw.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the allocation expression. It fires when the
 * allocation is a plain {@code new} - not the {@code new (std::nothrow)}
 * form - when its result is the initialiser of a pointer variable, and when
 * the enclosing function contains no try block.</p>
 */
public final class NewNoExceptionSafetyChecker extends AbstractStyleCheck {

    public NewNoExceptionSafetyChecker() {
        super("new-no-exc-safety", "raw new without exception safety",
                REQUIRED, ICPPASTNewExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTNewExpression alloc)) return;
        if (isNothrow(alloc)) return;
        IASTNode parent = alloc.getParent();
        if (!(parent instanceof IASTInitializer init)) return;
        IASTDeclarator declarator = declaratorOf(init);
        if (declarator == null) return;
        if (declarator.getPointerOperators() == null
                || declarator.getPointerOperators().length == 0) {
            return;                                   // not stored in a raw pointer
        }
        IASTFunctionDefinition fn = enclosingFunction(alloc);
        if (fn == null) return;                       // a namespace-scope initialiser
        if (hasTryBlock(fn)) return;
        flag(ctx, alloc, "raw new stored in a pointer, in a function without a handler");
    }

    /** Whether the allocation is the non-throwing form. */
    private static boolean isNothrow(ICPPASTNewExpression alloc) {
        IASTInitializerClause[] placement = alloc.getPlacementArguments();
        if (placement == null || placement.length == 0) return false;
        for (IASTInitializerClause clause : placement) {
            if (clause == null) continue;
            String raw = clause.getRawSignature();
            if (raw != null && raw.contains("nothrow")) return true;
        }
        return false;
    }

    /** The declarator an initialiser belongs to. */
    private static IASTDeclarator declaratorOf(IASTInitializer init) {
        IASTNode parent = init.getParent();
        if (parent instanceof IASTDeclarator d) return d;
        return null;
    }

    /** Whether the function contains a try block. */
    private static boolean hasTryBlock(IASTFunctionDefinition fn) {
        for (IASTNode child : fn.getChildren()) {
            if (child == null) continue;
            if (containsTryBlock(child)) return true;
        }
        return false;
    }

    /** Whether a subtree contains a try block. */
    private static boolean containsTryBlock(IASTNode node) {
        if (node instanceof ICPPASTTryBlockStatement) return true;
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            if (containsTryBlock(kid)) return true;
        }
        return false;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
