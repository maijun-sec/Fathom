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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "inappropriate-operand-type".
 *
 * <p>Detects: an operand of an inappropriate essential type.</p>
 *
 * <p>The bitwise operators and the remainder operator work on the bit
 * pattern of an integer. A floating-point operand or a pointer operand has
 * no bit pattern of that kind, so the conversion the operator performs is
 * not what the expression reads as. The rule reports those operands.</p>
 */
public final class InappropriateOperandTypeChecker extends AbstractStyleCheck {

    public InappropriateOperandTypeChecker() {
        super("inappropriate-operand-type", "operand of an inappropriate essential type",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (!isBitPatternOperator(operator)) return;
        IType left = typeOf(binary.getOperand1());
        IType right = typeOf(binary.getOperand2());
        if (isInappropriate(left) || isInappropriate(right)) {
            flag(ctx, binary, "operand of an inappropriate essential type");
        }
    }

    /** The operators that work on the bit pattern of an integer. */
    private static boolean isBitPatternOperator(int operator) {
        return operator == IASTBinaryExpression.op_binaryAnd
                || operator == IASTBinaryExpression.op_binaryXor
                || operator == IASTBinaryExpression.op_binaryOr
                || operator == IASTBinaryExpression.op_modulo;
    }

    /** True for the operand types that have no integer bit pattern. */
    private static boolean isInappropriate(IType type) {
        if (type == null) return false;
        IType resolved = resolve(type);
        if (resolved instanceof IPointerType) return true;
        if (!(resolved instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128;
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
