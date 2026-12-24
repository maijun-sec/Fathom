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

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unreachable-assertion".
 *
 * <p>Detects: an assertion that can never fail.</p>
 *
 * <p>An assertion whose condition is a constant carries no information: it
 * either always holds or always fails, and in both cases the check it is
 * supposed to perform is missing.</p>
 *
 * <p>The rule fires on a call to {@code assert} whose first argument is the
 * literal {@code true} or a number other than zero.</p>
 */
public final class UnreachableAssertionChecker extends AbstractStyleCheck {

    public UnreachableAssertionChecker() {
        super("unreachable-assertion", "assertion that can never fail",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return;
        IASTName name = id.getName();
        if (name == null) return;
        if (!"assert".equals(name.getRawSignature())) return;
        IASTInitializerClause[] arguments = call.getArguments();
        if (arguments == null || arguments.length == 0) return;
        IASTInitializerClause first = arguments[0];
        if (!(first instanceof IASTLiteralExpression literal)) return;
        if (!isAlwaysTrue(literal)) return;
        flag(ctx, call, "assertion that can never fail: " + literal.getRawSignature());
    }

    /** True for the literal {@code true} and for a number other than zero. */
    private static boolean isAlwaysTrue(IASTLiteralExpression literal) {
        int kind = literal.getKind();
        if (kind == IASTLiteralExpression.lk_true) return true;
        if (kind != IASTLiteralExpression.lk_integer_constant
                && kind != IASTLiteralExpression.lk_float_constant) {
            return false;
        }
        Double value = numericValue(literal);
        return value != null && value != 0.0d;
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
