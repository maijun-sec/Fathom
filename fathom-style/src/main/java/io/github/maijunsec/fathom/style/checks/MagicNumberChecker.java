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
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "magic-number".
 *
 * <p>Detects: a number that should have been given a name.</p>
 *
 * <p>A number with an absolute value of at least three that is used as an
 * operand of an operator or as an argument of a call carries a quantity
 * that the reader has to decode: {@code buffer[1024]} says nothing about
 * why 1024. A named constant says it.</p>
 *
 * <p>The rule leaves out the places where a number is <em>meant</em> to be
 * a constant:</p>
 * <ul>
 *   <li>the value assigned to a variable - an initialisation states a
 *       value, it does not compute one;</li>
 *   <li>the value of a {@code const} declaration;</li>
 *   <li>the value of an enumerator;</li>
 *   <li>the bound of an array;</li>
 *   <li>a macro definition - a macro is not part of the AST tree, so a
 *       number inside a {@code #define} is never seen.</li>
 * </ul>
 */
public final class MagicNumberChecker extends AbstractStyleCheck {

    /** The smallest absolute value that is reported. */
    private static final double MAGIC_THRESHOLD = 3.0d;

    public MagicNumberChecker() {
        super("magic-number", "number that should have been given a name",
              ADVISORY, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression literal)) return;
        int kind = literal.getKind();
        if (kind != IASTLiteralExpression.lk_integer_constant
                && kind != IASTLiteralExpression.lk_float_constant) {
            return;
        }
        Double value = numericValue(literal);
        if (value == null) return;
        if (Math.abs(value) < MAGIC_THRESHOLD) return;
        IASTNode parent = literal.getParent();
        if (!isUsedAsOperand(parent, literal)) return;
        if (isPartOfConstantDefinition(literal)) return;
        flag(ctx, literal, "magic number: " + literal.getRawSignature());
    }

    /** True when the literal is an operand of an operator or an argument. */
    private static boolean isUsedAsOperand(IASTNode parent, IASTLiteralExpression literal) {
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() == IASTBinaryExpression.op_assign) {
                // the value assigned to a variable is an initialisation, not
                // a quantity in a computation
                return false;
            }
            return binary.getOperand1() == literal || binary.getOperand2() == literal;
        }
        if (parent instanceof IASTFunctionCallExpression call) {
            for (IASTInitializerClause argument : call.getArguments()) {
                if (argument == literal) return true;
            }
        }
        return false;
    }

    /** True when the literal belongs to a const declaration or an enumerator. */
    private static boolean isPartOfConstantDefinition(IASTLiteralExpression literal) {
        for (IASTNode cur = literal.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTEnumerationSpecifier) return true;
            if (cur instanceof IASTSimpleDeclaration declaration) {
                IASTDeclSpecifier spec = declaration.getDeclSpecifier();
                if (spec != null && spec.isConst()) return true;
            }
            if (cur instanceof IASTFunctionDefinition) return false;
        }
        return false;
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
