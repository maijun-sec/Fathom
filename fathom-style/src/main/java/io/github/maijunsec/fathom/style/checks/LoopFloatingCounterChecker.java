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
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "loop-floating-counter".
 *
 * <p>Detects: an equality comparison between floating point values.</p>
 *
 * <p>Two floating point values that stand for the same quantity are rarely
 * equal bit for bit, so a direct equality comparison reports a difference
 * that is not there, and a comparison of two accumulated sums reports a
 * difference that is only rounding. The rule looks at the equality operators
 * and reports the ones whose operands are of a floating point type. A
 * comparison that uses a tolerance, and a comparison of integers, are left
 * alone.</p>
 */
public final class LoopFloatingCounterChecker extends AbstractStyleCheck {

    public LoopFloatingCounterChecker() {
        super("loop-floating-counter", "equality comparison between floating point values",
              REQUIRED, IASTBinaryExpression.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression bin)) return;
        int operator = bin.getOperator();
        if (operator != IASTBinaryExpression.op_equals
                && operator != IASTBinaryExpression.op_notequals) {
            return;
        }
        if (!isFloating(bin.getOperand1()) && !isFloating(bin.getOperand2())) return;
        flag(ctx, bin, "floating point values are compared for equality");
    }

    /** True when the expression has a floating point type. */
    private static boolean isFloating(IASTExpression expression) {
        if (expression == null) return false;
        try {
            return isFloatingType(expression.getExpressionType());
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** True when the type is a floating point type. */
    private static boolean isFloatingType(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128;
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
