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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-bool".
 *
 * <p>Detects: an implicit conversion to bool.</p>
 *
 * <p>A value used where a boolean is expected is converted implicitly. The
 * conversion is harmless for a value that already is a boolean, but for an
 * integer or a pointer it hides the intent: the reader cannot tell whether
 * the author meant a truth test or a numeric value. The rule reports every
 * operand of a boolean context whose type is not boolean.</p>
 */
public final class ImplicitBoolConversionChecker extends AbstractStyleCheck {

    public ImplicitBoolConversionChecker() {
        super("implicit-bool", "implicit conversion to bool",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (!isBooleanContext(expr)) return;
        IType type = typeOf(expr);
        if (type == null) return;
        if (!isResolved(type)) return;
        if (isBoolean(type)) return;
        flag(ctx, expr, "implicit conversion to bool");
    }

    /** True when the expression sits in a context that requires a boolean. */
    private static boolean isBooleanContext(IASTExpression expr) {
        IASTNode parent = expr.getParent();
        if (parent instanceof IASTIfStatement statement) {
            return statement.getConditionExpression() == expr;
        }
        if (parent instanceof IASTWhileStatement statement) {
            return statement.getCondition() == expr;
        }
        if (parent instanceof IASTDoStatement statement) {
            return statement.getCondition() == expr;
        }
        if (parent instanceof IASTForStatement statement) {
            return statement.getConditionExpression() == expr;
        }
        if (parent instanceof IASTConditionalExpression expression) {
            return expression.getLogicalConditionExpression() == expr;
        }
        if (parent instanceof IASTUnaryExpression unary) {
            return unary.getOperator() == IASTUnaryExpression.op_not
                    && unary.getOperand() == expr;
        }
        if (parent instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            boolean logical = operator == IASTBinaryExpression.op_logicalAnd
                    || operator == IASTBinaryExpression.op_logicalOr;
            return logical && (binary.getOperand1() == expr || binary.getOperand2() == expr);
        }
        return false;
    }

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isBoolean(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return false;
        return basic.getKind() == IBasicType.Kind.eBoolean;
    }

    /**
     * True when the type is known well enough to judge. A type that stays
     * a typedef after the typedefs are resolved, and a type the parser could
     * not work out at all, are both unknown and are left alone.
     */
    private static boolean isResolved(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return false;
        if (resolved instanceof ITypedef) return false;
        return !resolved.getClass().getSimpleName().startsWith("Problem");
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
