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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throw-from-dtor".
 *
 * <p>Detects: a throw inside a destructor.</p>
 *
 * <p>A destructor runs while the object is being destroyed, and it runs it
 * whether the destruction was caused by an exception or not. A destructor
 * that throws turns an orderly unwinding into a second failure, and the
 * program terminates. The members that were destroyed before the throw
 * are gone, so the object is left in a state no code can rely on.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue lists the call and the function definition as the node
 * types. CDT has no node for a throw statement: a throw is a unary
 * expression whose operator is {@code op_throw}, so the call node type
 * does not exist and the rule is dispatched on the unary expression. A
 * throw is reported when the function that encloses it is a destructor.</p>
 */
public final class ThrowFromDtorChecker extends AbstractStyleCheck {

    public ThrowFromDtorChecker() {
        super("throw-from-dtor", "throw inside a destructor",
                REQUIRED, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression expr)) return;
        if (expr.getOperator() != IASTUnaryExpression.op_throw) return;
        IASTFunctionDefinition fn = enclosingFunction(expr);
        if (fn == null) return;
        if (!isDestructor(fn)) return;
        flag(ctx, expr, "throw inside a destructor");
    }

    /** Whether a function definition is a destructor. */
    private static boolean isDestructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        IASTName name = fn.getDeclarator().getName();
        try {
            if (name.resolveBinding() instanceof ICPPMethod method && method.isDestructor()) {
                return true;
            }
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        String raw = name.getRawSignature();
        return raw != null && raw.trim().startsWith("~");
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
