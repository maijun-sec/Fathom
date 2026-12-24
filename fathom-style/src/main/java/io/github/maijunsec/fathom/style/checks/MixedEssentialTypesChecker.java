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
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "mixed-essential-types".
 *
 * <p>Detects: operands of an arithmetic operator from different essential
 * type categories.</p>
 *
 * <p>The essential type categories the rule distinguishes are floating
 * point, integer, character and boolean. Two operands of an arithmetic
 * operator belong to different categories when one of them changes the
 * meaning of the expression - a character promoted to an integer, an integer
 * turned into a floating-point value - and the reader has to look at the
 * declarations to know which happened. Signedness is a modifier of the
 * integer category, not a category of its own, so a signed and an unsigned
 * integer do not mix.</p>
 */
public final class MixedEssentialTypesChecker extends AbstractStyleCheck {

    /** The essential type categories the rule distinguishes. */
    private enum Category { FLOATING, INTEGER, CHARACTER, BOOLEAN, OTHER }

    public MixedEssentialTypesChecker() {
        super("mixed-essential-types", "operands of an arithmetic operator from different essential types",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (!isArithmetic(operator)) return;
        Category left = category(typeOf(binary.getOperand1()));
        Category right = category(typeOf(binary.getOperand2()));
        if (left == Category.OTHER || right == Category.OTHER) return;
        if (left == right) return;
        flag(ctx, binary, "operands of an arithmetic operator from different essential types");
    }

    private static boolean isArithmetic(int operator) {
        return operator == IASTBinaryExpression.op_plus
                || operator == IASTBinaryExpression.op_minus
                || operator == IASTBinaryExpression.op_multiply
                || operator == IASTBinaryExpression.op_divide
                || operator == IASTBinaryExpression.op_modulo;
    }

    private static Category category(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return Category.OTHER;
        IBasicType.Kind kind = basic.getKind();
        switch (kind) {
            case eFloat:
            case eDouble:
            case eFloat128:
                return Category.FLOATING;
            case eBoolean:
                return Category.BOOLEAN;
            case eChar:
            case eChar8:
                return Category.CHARACTER;
            case eInt:
            case eInt128:
            case eWChar:
            case eChar16:
            case eChar32:
                return Category.INTEGER;
            default:
                return Category.OTHER;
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
