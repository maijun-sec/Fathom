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

import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "incorrect-operator".
 *
 * <p>Detects: a bitwise operator used where a logical operator was
 * meant.</p>
 *
 * <p>Two shapes are reported:</p>
 * <ul>
 *   <li>a binary {@code &} or {@code |} whose two operands are boolean
 *       expressions - the operands are already true or false, so the
 *       short-circuiting {@code &&} and {@code ||} were meant;</li>
 *   <li>a unary {@code ~} applied to a boolean expression - the bitwise
 *       negation of a boolean is never what the author wanted, the logical
 *       negation {@code !} is.</li>
 * </ul>
 *
 * <p>An operand counts as boolean when it is a comparison, a logical
 * operator, a boolean literal, a negation or a variable of type
 * {@code bool}. Parentheses do not change the shape: the parser keeps them
 * as a bracketed primary, which the rule looks through.</p>
 */
public final class IncorrectOperatorChecker extends AbstractStyleCheck {

    public IncorrectOperatorChecker() {
        super("incorrect-operator", "operator that does not do what the code intends",
              REQUIRED, IASTBinaryExpression.class, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTBinaryExpression binary) {
            checkBinary(ctx, binary);
            return;
        }
        if (node instanceof IASTUnaryExpression unary) {
            checkUnary(ctx, unary);
        }
    }

    /** A bitwise and or or applied to two boolean operands. */
    private void checkBinary(StyleContext ctx, IASTBinaryExpression binary) {
        int operator = binary.getOperator();
        if (operator != IASTBinaryExpression.op_binaryAnd
                && operator != IASTBinaryExpression.op_binaryOr) {
            return;
        }
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (left == null || right == null) return;
        if (!isBooleanExpression(left) || !isBooleanExpression(right)) return;
        flag(ctx, binary, "bitwise operator on boolean operands: "
                + binary.getRawSignature());
    }

    /** A bitwise negation applied to a boolean operand. */
    private void checkUnary(StyleContext ctx, IASTUnaryExpression unary) {
        if (unary.getOperator() != IASTUnaryExpression.op_tilde) return;
        IASTExpression operand = unary.getOperand();
        if (operand == null) return;
        if (!isBooleanExpression(operand)) return;
        flag(ctx, unary, "bitwise negation of a boolean: " + unary.getRawSignature());
    }

    /** True when the expression evaluates to a truth value. */
    private static boolean isBooleanExpression(IASTExpression expression) {
        IASTExpression expr = unwrap(expression);
        if (expr instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            return operator == IASTBinaryExpression.op_equals
                    || operator == IASTBinaryExpression.op_notequals
                    || operator == IASTBinaryExpression.op_lessThan
                    || operator == IASTBinaryExpression.op_greaterThan
                    || operator == IASTBinaryExpression.op_lessEqual
                    || operator == IASTBinaryExpression.op_greaterEqual
                    || operator == IASTBinaryExpression.op_logicalAnd
                    || operator == IASTBinaryExpression.op_logicalOr;
        }
        if (expr instanceof IASTLiteralExpression literal) {
            return literal.getKind() == IASTLiteralExpression.lk_true
                    || literal.getKind() == IASTLiteralExpression.lk_false;
        }
        if (expr instanceof IASTUnaryExpression unary) {
            return unary.getOperator() == IASTUnaryExpression.op_not;
        }
        if (expr instanceof IASTIdExpression) {
            return isBooleanTyped(expr);
        }
        return false;
    }

    /** Look through the parentheses the parser keeps as a node. */
    private static IASTExpression unwrap(IASTExpression expression) {
        IASTExpression current = expression;
        while (current instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_bracketedPrimary) {
            IASTExpression operand = unary.getOperand();
            if (operand == null) return current;
            current = operand;
        }
        return current;
    }

    /** True when the expression has the type {@code bool}. */
    private static boolean isBooleanTyped(IASTExpression expression) {
        IType type;
        try {
            type = expression.getExpressionType();
        } catch (RuntimeException ex) {
            return false;
        }
        if (!(type instanceof IBasicType basic)) return false;
        return basic.getKind() == IBasicType.Kind.eBoolean;
    }
}
