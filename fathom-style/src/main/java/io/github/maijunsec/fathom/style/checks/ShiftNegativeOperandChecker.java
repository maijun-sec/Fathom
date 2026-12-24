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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "shift-negative-operand".
 *
 * <p>Detects: a shift by a negative amount.</p>
 *
 * <p>Shifting by a negative amount has no meaning: the language defines the
 * result only for a non-negative count. The rule reports the shift when the
 * right operand is a negative constant.</p>
 */
public final class ShiftNegativeOperandChecker extends AbstractStyleCheck {

    public ShiftNegativeOperandChecker() {
        super("shift-negative-operand", "shift by a negative amount",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (operator != IASTBinaryExpression.op_shiftLeft
                && operator != IASTBinaryExpression.op_shiftRight) {
            return;
        }
        IASTExpression amount = binary.getOperand2();
        if (!isNegativeConstant(amount)) return;
        flag(ctx, binary, "shift by a negative amount");
    }

    /** True when the expression is a negative integer constant. */
    private static boolean isNegativeConstant(IASTExpression expr) {
        if (expr == null) return false;
        if (expr instanceof IASTUnaryExpression unary) {
            if (unary.getOperator() != IASTUnaryExpression.op_minus) return false;
            return isLiteral(unary.getOperand());
        }
        if (expr instanceof IASTLiteralExpression literal) {
            try {
                return new String(literal.getValue()).trim().startsWith("-");
            } catch (RuntimeException ex) {
                return false;
            }
        }
        return false;
    }

    private static boolean isLiteral(IASTExpression expr) {
        return expr instanceof IASTLiteralExpression literal
                && literal.getKind() == IASTLiteralExpression.lk_integer_constant;
    }
}
