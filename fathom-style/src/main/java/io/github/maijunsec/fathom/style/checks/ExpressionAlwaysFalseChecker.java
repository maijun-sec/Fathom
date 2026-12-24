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
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "expression-always-false".
 *
 * <p>Detects: an expression that is always false.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.0.2 - a controlling expression
 * should not be invariant.</p>
 *
 * <h2>What is always false</h2>
 * <ul>
 *   <li>a comparison whose two operands are syntactically identical and
 *       whose operator is {@code !=}, {@code <} or {@code >} - the
 *       comparison fails for every value;</li>
 *   <li>the boolean literal {@code false};</li>
 *   <li>the numeric literal zero;</li>
 *   <li>{@code x && !x} - the two operands cannot both hold.</li>
 * </ul>
 *
 * <p>The rule only reports an expression that is used as a truth value: the
 * condition of a statement or an operand of {@code &&}, {@code ||} or
 * {@code !}. A number that is used as a number is not an always-false
 * expression.</p>
 */
public final class ExpressionAlwaysFalseChecker extends AbstractStyleCheck {

    public ExpressionAlwaysFalseChecker() {
        super("expression-always-false", "expression that is always false",
              ADVISORY, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expression)) return;
        if (!isBooleanContext(expression)) return;
        IASTExpression expr = unwrap(expression);
        if (!isAlwaysFalse(expr)) return;
        flag(ctx, expression, "expression is always false: "
                + expression.getRawSignature());
    }

    /** True for the expressions whose value never changes. */
    private static boolean isAlwaysFalse(IASTExpression expression) {
        if (expression instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            if (operator == IASTBinaryExpression.op_notequals
                    || operator == IASTBinaryExpression.op_lessThan
                    || operator == IASTBinaryExpression.op_greaterThan) {
                return sameOperands(binary);
            }
            if (operator == IASTBinaryExpression.op_logicalAnd) {
                return isContradiction(binary);
            }
            return false;
        }
        if (expression instanceof IASTLiteralExpression literal) {
            int kind = literal.getKind();
            if (kind == IASTLiteralExpression.lk_false) return true;
            if (kind == IASTLiteralExpression.lk_integer_constant
                    || kind == IASTLiteralExpression.lk_float_constant) {
                Double value = numericValue(literal);
                return value != null && value == 0.0d;
            }
        }
        return false;
    }

    /** True when the two operands of a comparison are the same text. */
    private static boolean sameOperands(IASTBinaryExpression binary) {
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (left == null || right == null) return false;
        String leftText = text(left);
        String rightText = text(right);
        return !leftText.isEmpty() && leftText.equals(rightText);
    }

    /** True for {@code x && !x} and {@code !x && x}. */
    private static boolean isContradiction(IASTBinaryExpression binary) {
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (left == null || right == null) return false;
        String leftText = text(left);
        String negated = negatedText(right);
        if (negated != null) return negated.equals(leftText);
        negated = negatedText(left);
        return negated != null && negated.equals(text(right));
    }

    /** The text of the operand of a negation, or {@code null}. */
    private static String negatedText(IASTExpression expression) {
        IASTExpression expr = unwrap(expression);
        if (!(expr instanceof IASTUnaryExpression unary)) return null;
        if (unary.getOperator() != IASTUnaryExpression.op_not) return null;
        IASTExpression operand = unary.getOperand();
        return operand == null ? null : text(operand);
    }

    /** True when the expression is used as a truth value. */
    private static boolean isBooleanContext(IASTExpression expression) {
        if (isControllingExpression(expression)) return true;
        IASTNode parent = expression.getParent();
        if (parent instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            return operator == IASTBinaryExpression.op_logicalAnd
                    || operator == IASTBinaryExpression.op_logicalOr;
        }
        if (parent instanceof IASTUnaryExpression unary) {
            return unary.getOperator() == IASTUnaryExpression.op_not;
        }
        return false;
    }

    /** True when the expression is the condition of a statement. */
    private static boolean isControllingExpression(IASTExpression expression) {
        IASTNode parent = expression.getParent();
        if (parent instanceof IASTIfStatement statement) {
            return statement.getConditionExpression() == expression;
        }
        if (parent instanceof IASTWhileStatement statement) {
            return statement.getCondition() == expression;
        }
        if (parent instanceof IASTDoStatement statement) {
            return statement.getCondition() == expression;
        }
        if (parent instanceof IASTForStatement statement) {
            return statement.getConditionExpression() == expression;
        }
        if (parent instanceof IASTConditionalExpression conditional) {
            return conditional.getLogicalConditionExpression() == expression;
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

    /** The text of an expression, with the whitespace collapsed. */
    private static String text(IASTExpression expression) {
        String raw = expression.getRawSignature();
        if (raw == null) return "";
        return raw.replaceAll("\\s+", " ").trim();
    }

    /** The value of a numeric literal, or {@code null} when it has none. */
    private static Double numericValue(IASTLiteralExpression literal) {
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffix(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && digits.charAt(0) == '0'
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return (double) Long.parseLong(digits.substring(2), 16);
            }
            if (digits.indexOf('.') >= 0 || digits.indexOf('e') >= 0
                    || digits.indexOf('E') >= 0) {
                return Double.parseDouble(digits);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return (double) Long.parseLong(digits.substring(1), 8);
            }
            return (double) Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** True for the characters that suffix a numeric literal. */
    private static boolean isSuffix(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L' || c == 'f' || c == 'F';
    }
}
