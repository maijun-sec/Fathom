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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "new-delete-mismatch".
 *
 * <p>Detects: an allocation and a deallocation that do not match - a
 * {@code delete} on a pointer that was allocated with {@code new[]}, or a
 * {@code delete[]} on a pointer that was allocated with {@code new}.</p>
 *
 * <p>The two forms allocate different things: {@code new[]} allocates an
 * array and {@code delete[]} releases it element by element, while
 * {@code delete} releases one object. Mixing them is undefined behaviour.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the deallocation expression. The pointer it
 * releases is traced back to the initialiser of its declaration in the same
 * function; when that initialiser is an allocation expression, the array
 * form of the allocation and the array form of the deallocation have to
 * agree. A pointer whose allocation cannot be seen in the same function is
 * not reported - the value may come from anywhere.</p>
 */
public final class NewDeleteMismatchChecker extends AbstractStyleCheck {

    public NewDeleteMismatchChecker() {
        super("new-delete-mismatch", "allocation and deallocation that do not match",
                REQUIRED, ICPPASTNewExpression.class, ICPPASTDeleteExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTDeleteExpression del)) return;
        IASTFunctionDefinition fn = enclosingFunction(del);
        if (fn == null) return;
        String variable = operandName(del);
        if (variable == null) return;
        ICPPASTNewExpression allocation = allocationOf(fn, variable);
        if (allocation == null) return;
        boolean arrayAllocation = allocation.isArrayAllocation();
        boolean arrayDeallocation = del.isVectored();
        if (arrayAllocation == arrayDeallocation) return;
        if (arrayDeallocation) {
            flag(ctx, del, "delete[] applied to a pointer allocated with new, not new[]");
        } else {
            flag(ctx, del, "delete applied to a pointer allocated with new[]");
        }
    }

    /** The name of the variable a deallocation releases. */
    private static String operandName(ICPPASTDeleteExpression del) {
        if (del.getOperand() == null) return null;
        if (!(del.getOperand() instanceof org.eclipse.cdt.core.dom.ast.IASTIdExpression id)) {
            return null;
        }
        if (id.getName() == null) return null;
        String raw = id.getName().getRawSignature();
        if (raw == null) return null;
        raw = raw.trim();
        return raw.isEmpty() ? null : raw;
    }

    /**
     * The allocation the named pointer was initialised from, looked up in the
     * declarations of the same function.
     */
    private static ICPPASTNewExpression allocationOf(IASTFunctionDefinition fn, String variable) {
        for (IASTNode child : fn.getChildren()) {
            if (child == null) continue;
            ICPPASTNewExpression found = searchAllocation(child, variable);
            if (found != null) return found;
        }
        return null;
    }

    /** Searches a subtree for the allocation of the named pointer. */
    private static ICPPASTNewExpression searchAllocation(IASTNode node, String variable) {
        if (node instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
            for (org.eclipse.cdt.core.dom.ast.IASTDeclarator d : sd.getDeclarators()) {
                if (d == null || d.getName() == null) continue;
                String raw = d.getName().getRawSignature();
                if (raw == null || !raw.trim().equals(variable)) continue;
                if (d.getInitializer() == null) continue;
                ICPPASTNewExpression found = findNew(d.getInitializer());
                if (found != null) return found;
            }
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            ICPPASTNewExpression found = searchAllocation(kid, variable);
            if (found != null) return found;
        }
        return null;
    }

    /** The allocation expression inside an initialiser, or {@code null}. */
    private static ICPPASTNewExpression findNew(IASTNode node) {
        if (node instanceof ICPPASTNewExpression alloc) return alloc;
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            ICPPASTNewExpression found = findNew(kid);
            if (found != null) return found;
        }
        return null;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
