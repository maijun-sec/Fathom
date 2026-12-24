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
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "shift-out-of-range".
 *
 * <p>Detects: a shift by an amount that is not smaller than the operand
 * width.</p>
 *
 * <p>Shifting an integral value by at least its width has no defined
 * result. The rule reports the shift when the amount is a constant that is
 * not smaller than the width of the shifted operand.</p>
 */
public final class ShiftOutOfRangeChecker extends AbstractStyleCheck {

    public ShiftOutOfRangeChecker() {
        super("shift-out-of-range", "shift amount not smaller than the operand width",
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
        int width = widthOf(typeOf(binary.getOperand1()));
        if (width <= 0) return;
        Long amount = literalValue(binary.getOperand2());
        if (amount == null) return;
        if (amount < width) return;
        flag(ctx, binary, "shift amount not smaller than the operand width");
    }

    /** The width of an integral type in bits, or -1 when it is unknown. */
    private static int widthOf(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return -1;
        IBasicType.Kind kind = basic.getKind();
        switch (kind) {
            case eBoolean:
                return 1;
            case eChar:
            case eChar8:
                return 8;
            case eChar16:
            case eWChar:
                return 16;
            case eChar32:
                return 32;
            case eInt:
            case eInt128:
                if (basic.isLong() || basic.isLongLong()) return 64;
                if (basic.isShort()) return 16;
                return 32;
            default:
                return -1;
        }
    }

    /** The value of an integer literal, or {@code null} when it is not one. */
    private static Long literalValue(IASTExpression expr) {
        if (!(expr instanceof IASTLiteralExpression literal)) return null;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return null;
        String text;
        try {
            text = new String(literal.getValue()).trim();
        } catch (RuntimeException ex) {
            return null;
        }
        int end = text.length();
        while (end > 0 && Character.isLetter(text.charAt(end - 1))) end--;
        text = text.substring(0, end).trim();
        if (text.isEmpty()) return null;
        try {
            if (text.length() > 1 && text.charAt(0) == '0') {
                if (text.startsWith("0x") || text.startsWith("0X")) {
                    return Long.parseLong(text.substring(2), 16);
                }
                if (text.startsWith("0b") || text.startsWith("0B")) {
                    return Long.parseLong(text.substring(2), 2);
                }
                return Long.parseLong(text.substring(1), 8);
            }
            return Long.parseLong(text);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Strip typedefs so the underlying type can be classified. */
    private static IType resolve(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return current;
            current = next;
        }
        return current;
    }
}
