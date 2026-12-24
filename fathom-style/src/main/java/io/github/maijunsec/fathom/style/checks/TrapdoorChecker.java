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
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "trapdoor".
 *
 * <p>Detects: a branch that is taken only for one magic value.</p>
 *
 * <p>A branch that compares a variable against a constant nobody could
 * guess is a switch nobody can reach from the outside - a licence check, a
 * developer back door, a time bomb. The code around it looks ordinary, so
 * the branch survives review.</p>
 *
 * <p>The predicate: the condition of an {@code if} or a {@code while}
 * compares an identifier against a magic constant - an integer literal
 * whose absolute value is at least a thousand, or a string literal of at
 * least six characters. The comparison is looked for through the
 * {@code &&} and {@code ||} of the condition, so
 * {@code if (ready && x == 4711)} is reported as well.</p>
 */
public final class TrapdoorChecker extends AbstractStyleCheck {

    /** The smallest integer literal that counts as a magic constant. */
    private static final long MINIMUM_MAGNITUDE = 1000L;

    /** The shortest string literal that counts as a magic constant. */
    private static final int MINIMUM_STRING_LENGTH = 6;

    public TrapdoorChecker() {
        super("trapdoor", "branch guarded by a magic constant",
              REQUIRED, IASTIfStatement.class, IASTWhileStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        IASTExpression condition = null;
        if (node instanceof IASTIfStatement statement) {
            condition = statement.getConditionExpression();
        } else if (node instanceof IASTWhileStatement statement) {
            condition = statement.getCondition();
        }
        if (condition == null) return;
        if (!hasMagicComparison(condition)) return;
        flag(ctx, node, "branch guarded by a magic constant: "
                + StyleContext.textOf(condition));
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Whether the condition holds a comparison against a magic constant.
     *
     * <p>The search walks through the {@code &&} and {@code ||} of the
     * condition; any other operator ends the walk, because the
     * comparison is then in a sub-expression the rule does not follow.</p>
     */
    private static boolean hasMagicComparison(IASTExpression expression) {
        if (!(expression instanceof IASTBinaryExpression binary)) return false;
        int operator = binary.getOperator();
        if (operator == IASTBinaryExpression.op_logicalAnd
                || operator == IASTBinaryExpression.op_logicalOr) {
            return hasMagicComparison(binary.getOperand1())
                    || hasMagicComparison(binary.getOperand2());
        }
        if (!isComparison(operator)) return false;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        return (isIdentifier(left) && isMagicConstant(right))
                || (isIdentifier(right) && isMagicConstant(left));
    }

    /** Whether the operator is a comparison. */
    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals
                || operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterEqual;
    }

    /** Whether the expression is a plain identifier. */
    private static boolean isIdentifier(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        return name != null && name.getRawSignature() != null;
    }

    /** Whether the expression is a magic constant. */
    private static boolean isMagicConstant(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        int kind = literal.getKind();
        if (kind == IASTLiteralExpression.lk_integer_constant) {
            Long value = integerValue(literal.getRawSignature());
            return value != null && Math.abs(value) >= MINIMUM_MAGNITUDE;
        }
        if (kind == IASTLiteralExpression.lk_string_literal) {
            String raw = literal.getRawSignature();
            if (raw == null) return false;
            return raw.length() >= MINIMUM_STRING_LENGTH;
        }
        return false;
    }

    /** The value of an integer literal, or {@code null} when it cannot be read. */
    private static Long integerValue(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffix(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && digits.charAt(0) == '0'
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return Long.parseLong(digits.substring(2), 16);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return Long.parseLong(digits.substring(1), 8);
            }
            return Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** Whether the character is an integer literal suffix. */
    private static boolean isSuffix(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }
}
