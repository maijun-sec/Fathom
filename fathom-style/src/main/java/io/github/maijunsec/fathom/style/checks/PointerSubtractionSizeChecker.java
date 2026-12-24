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

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-subtraction-size".
 *
 * <p>Detects: a subtraction of two pointers that do not come from the
 * same object.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.7.2 (Required).</p>
 *
 * <p>The difference of two pointers is only meaningful when both point
 * into the same array: it is then the number of elements between them.
 * Subtracting two unrelated pointers has no defined value at all, and on
 * most machines it produces a number large enough to be used as an index
 * into an array that is much smaller.</p>
 *
 * <p>The predicate: a subtraction whose two operands are pointers, whose
 * base objects differ. The base of an operand is the identifier under
 * the address-of operator or under a subscript, or the operand itself
 * when it is a plain identifier: {@code &amp;arr[i] - &amp;arr[j]} has the
 * base {@code arr} on both sides and is not reported, while {@code p - q}
 * has the bases {@code p} and {@code q} and is.</p>
 */
public final class PointerSubtractionSizeChecker extends AbstractStyleCheck {

    public PointerSubtractionSizeChecker() {
        super("pointer-subtraction-size", "pointer subtraction between unrelated objects",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_minus) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (!isPointer(left) || !isPointer(right)) return;
        String leftBase = baseOf(left);
        String rightBase = baseOf(right);
        if (leftBase == null || rightBase == null) return;
        if (leftBase.equals(rightBase)) return;
        flag(ctx, binary, "pointer subtraction between unrelated objects: "
                + StyleContext.textOf(binary));
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the expression is a pointer. */
    private static boolean isPointer(IASTExpression expression) {
        if (expression == null) return false;
        IType type = expression.getExpressionType();
        return type instanceof IPointerType;
    }

    /**
     * The name of the object an operand points into.
     *
     * <p>{@code p} has the base {@code p}, {@code &amp;arr[i]} and
     * {@code arr[i]} have the base {@code arr}. An operand the rule
     * cannot read has no base, and the rule then stays silent.</p>
     */
    private static String baseOf(IASTExpression expression) {
        if (expression instanceof IASTUnaryExpression unary) {
            if (unary.getOperator() != IASTUnaryExpression.op_amper) return null;
            IASTExpression operand = unary.getOperand();
            if (operand == null) return null;
            return baseOf(operand);
        }
        if (expression instanceof IASTArraySubscriptExpression subscript) {
            return identifierOf(subscript.getArrayExpression());
        }
        return identifierOf(expression);
    }

    /** The name an expression names, or {@code null}. */
    private static String identifierOf(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        return name.getRawSignature();
    }
}
