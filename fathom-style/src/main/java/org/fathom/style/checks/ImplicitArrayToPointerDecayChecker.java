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

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-array-decay".
 *
 * <p>Detects: an array that decays to a pointer in a call.</p>
 *
 * <p>An array passed to a function is converted to a pointer to its first
 * element. The size of the array is lost at that point and only the callee
 * knows the real extent, so the rule reports the decay. Subscripting an array
 * is not reported: {@code a[i]} is the idiomatic way to read an array and the
 * decay there carries no information the reader does not already have.</p>
 */
public final class ImplicitArrayToPointerDecayChecker extends AbstractStyleCheck {

    public ImplicitArrayToPointerDecayChecker() {
        super("implicit-array-decay", "array decays to a pointer in a call",
                REQUIRED, IASTExpression.class, IASTArraySubscriptExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (isStringLiteral(expr)) return;
        if (!(expr.getParent() instanceof IASTFunctionCallExpression call)) return;
        if (!isArgumentOf(call, expr)) return;
        IType type = typeOf(expr);
        if (type == null) return;
        if (!isArray(type)) return;
        flag(ctx, expr, "array decays to a pointer in a call");
    }

    /**
     * A string literal is an array too, but it decays on every use and its
     * size is of no interest to the reader, so it is not reported.
     */
    private static boolean isStringLiteral(IASTExpression expr) {
        return expr instanceof IASTLiteralExpression literal
                && literal.getKind() == IASTLiteralExpression.lk_string_literal;
    }

    /** True when the expression is one of the arguments of the call. */
    private static boolean isArgumentOf(IASTFunctionCallExpression call, IASTExpression expr) {
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return false;
        for (IASTInitializerClause arg : args) {
            if (arg == expr) return true;
        }
        return false;
    }

    private static IType typeOf(IASTExpression expr) {
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isArray(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return false;
            current = next;
        }
        return current instanceof IArrayType;
    }
}
