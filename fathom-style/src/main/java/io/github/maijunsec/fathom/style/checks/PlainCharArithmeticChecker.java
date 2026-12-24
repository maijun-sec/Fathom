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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "plain-char-arithmetic".
 *
 * <p>Detects: arithmetic that uses a plain {@code char} operand.</p>
 *
 * <p>A plain char is promoted to int before the arithmetic, so the
 * result silently depends on whether the char holds a signed or an
 * unsigned value. Converting the character to a wider type first says
 * what was meant.</p>
 */
public final class PlainCharArithmeticChecker extends AbstractStyleCheck {

    public PlainCharArithmeticChecker() {
        super("plain-char-arithmetic", "arithmetic on a plain char operand",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression bin)) return;
        if (!isArithmetic(bin.getOperator())) return;
        if (!isPlainChar(bin.getOperand1()) && !isPlainChar(bin.getOperand2())) return;
        flag(ctx, bin, "arithmetic on a plain char operand: " + bin.getRawSignature());
    }

    /** Whether the operator is an arithmetic operator. */
    private static boolean isArithmetic(int operator) {
        return operator == IASTBinaryExpression.op_plus
                || operator == IASTBinaryExpression.op_minus
                || operator == IASTBinaryExpression.op_multiply
                || operator == IASTBinaryExpression.op_divide
                || operator == IASTBinaryExpression.op_modulo;
    }

    /** Whether the expression has the type plain {@code char}. */
    private static boolean isPlainChar(IASTExpression expression) {
        if (expression == null) return false;
        IType type = expression.getExpressionType();
        if (type == null) return false;
        String text = type.toString();
        return "char".equals(text);
    }
}
