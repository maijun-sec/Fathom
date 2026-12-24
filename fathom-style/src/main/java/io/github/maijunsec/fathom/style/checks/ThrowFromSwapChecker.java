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
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throw-from-swap".
 *
 * <p>Detects: a throw inside a swap function.</p>
 *
 * <p>A swap function is expected to exchange the state of two objects and
 * to leave them usable whichever way it returns. When it throws, the two
 * objects may be left half exchanged, and the caller that caught the
 * exception cannot tell how far the exchange got.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue lists the call and the function definition as the node
 * types. CDT has no node for a throw statement: a throw is a unary
 * expression whose operator is {@code op_throw}, so the call node type
 * does not exist and the rule is dispatched on the unary expression. A
 * throw is reported when the function that encloses it is named
 * {@code swap}, whether it is a member function of a class or a free
 * function.</p>
 */
public final class ThrowFromSwapChecker extends AbstractStyleCheck {

    /** The name of the function the rule is about. */
    private static final String SWAP = "swap";

    public ThrowFromSwapChecker() {
        super("throw-from-swap", "throw inside a swap function",
                REQUIRED, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression expr)) return;
        if (expr.getOperator() != IASTUnaryExpression.op_throw) return;
        IASTFunctionDefinition fn = enclosingFunction(expr);
        if (fn == null) return;
        if (!isSwap(fn)) return;
        flag(ctx, expr, "throw inside a swap function");
    }

    /** Whether a function definition is named swap. */
    private static boolean isSwap(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        IASTName name = fn.getDeclarator().getName();
        String raw = name.getRawSignature();
        if (raw == null) return false;
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        if (colon >= 0) raw = raw.substring(colon + 2).trim();
        return SWAP.equals(raw);
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
