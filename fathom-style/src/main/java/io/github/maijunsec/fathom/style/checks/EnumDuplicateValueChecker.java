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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier.IASTEnumerator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "enum-duplicate-value".
 *
 * <p>Detects: an enumerator whose value is already used by an earlier
 * enumerator of the same enumeration.</p>
 *
 * <p>Two enumerators with the same value make the enumeration ambiguous:
 * the value of the enumeration is the same whichever of them is meant, so
 * a switch over it cannot tell the two cases apart.</p>
 *
 * <p>Only values that can be read from the source are compared. An
 * enumerator whose value is an expression the rule cannot evaluate ends
 * the comparison, because the values behind it are unknown.</p>
 */
public final class EnumDuplicateValueChecker extends AbstractStyleCheck {

    public EnumDuplicateValueChecker() {
        super("enum-duplicate-value", "enumerator reuses a value of the same enum",
              REQUIRED, IASTEnumerationSpecifier.IASTEnumerator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEnumerator enumerator)) return;
        if (!(enumerator.getParent() instanceof IASTEnumerationSpecifier spec)) return;
        IASTEnumerator[] enumerators = spec.getEnumerators();
        if (enumerators.length == 0) return;
        if (enumerators[0] != enumerator) return;

        Map<Long, String> seen = new HashMap<>();
        Long previous = null;
        for (IASTEnumerator current : enumerators) {
            Long value = valueOf(current, previous);
            if (value == null) {
                previous = null;
                continue;
            }
            String first = seen.get(value);
            if (first != null) {
                flag(ctx, current, "enumerator '" + nameOf(current)
                        + "' reuses the value of '" + first + "'");
            } else {
                seen.put(value, nameOf(current));
            }
            previous = value;
        }
    }

    /**
     * The value of an enumerator.
     *
     * <p>An enumerator without a written value takes the value of the
     * previous one plus one. An expression the rule cannot read makes the
     * value unknown.</p>
     */
    private static Long valueOf(IASTEnumerator enumerator, Long previous) {
        IASTExpression expression = enumerator.getValue();
        if (expression == null) {
            return previous == null ? null : previous + 1L;
        }
        return literalValue(expression);
    }

    /** The value of a literal expression, or {@code null} when unknown. */
    private static Long literalValue(IASTExpression expression) {
        if (expression instanceof IASTLiteralExpression literal) {
            if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return null;
            return parseInteger(new String(literal.getValue()));
        }
        if (expression instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_minus) {
            IASTExpression operand = unary.getOperand();
            if (operand == null) return null;
            Long value = literalValue(operand);
            return value == null ? null : -value;
        }
        return null;
    }

    /** Parses an integer literal, ignoring the suffix and the base prefix. */
    private static Long parseInteger(String text) {
        if (text == null) return null;
        String trimmed = text.trim();
        int end = trimmed.length();
        while (end > 0) {
            char c = trimmed.charAt(end - 1);
            if (c == 'u' || c == 'U' || c == 'l' || c == 'L') {
                end--;
            } else {
                break;
            }
        }
        String number = trimmed.substring(0, end);
        if (number.isEmpty()) return null;
        try {
            if (number.startsWith("0x") || number.startsWith("0X")) {
                return Long.parseLong(number.substring(2), 16);
            }
            if (number.startsWith("0b") || number.startsWith("0B")) {
                return Long.parseLong(number.substring(2), 2);
            }
            if (number.length() > 1 && number.charAt(0) == '0') {
                return Long.parseLong(number.substring(1), 8);
            }
            return Long.parseLong(number);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** The name of an enumerator. */
    private static String nameOf(IASTEnumerator enumerator) {
        IASTName name = enumerator.getName();
        if (name == null) return "";
        String text = name.toString();
        return text == null ? "" : text.trim();
    }
}
