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
 * Content-derived rule id: "char-type-arithmetic".
 *
 * <p>Detects: arithmetic on an expression of character type.</p>
 *
 * <p>Arithmetic on a character value works on its promoted integer value,
 * so {@code c + 1} is not the addition of a character but the addition of an
 * integer that happens to come from a character. The rule reports the
 * arithmetic so that the promotion is visible in the source.</p>
 */
public final class CharTypeArithmeticChecker extends AbstractStyleCheck {

    public CharTypeArithmeticChecker() {
        super("char-type-arithmetic", "arithmetic on an expression of character type",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (!isArithmetic(operator)) return;
        if (!isCharacter(typeOf(binary.getOperand1()))
                && !isCharacter(typeOf(binary.getOperand2()))) {
            return;
        }
        flag(ctx, binary, "arithmetic on an expression of character type");
    }

    private static boolean isArithmetic(int operator) {
        return operator == IASTBinaryExpression.op_plus
                || operator == IASTBinaryExpression.op_minus
                || operator == IASTBinaryExpression.op_multiply
                || operator == IASTBinaryExpression.op_divide;
    }

    /** True for the character types: plain, signed and unsigned char. */
    private static boolean isCharacter(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eChar || kind == IBasicType.Kind.eChar8;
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
