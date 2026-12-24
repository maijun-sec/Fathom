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

import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-conversion-cond".
 *
 * <p>Detects: an implicit conversion in a controlling expression.</p>
 *
 * <p>The controlling expression of an {@code if}, a loop or a conditional
 * operator is converted to a boolean. When the expression is not already a
 * boolean the conversion is implicit, and the rule reports it.</p>
 */
public final class ImplicitConversionInConditionChecker extends AbstractStyleCheck {

    public ImplicitConversionInConditionChecker() {
        super("implicit-conversion-cond", "implicit conversion in a controlling expression",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (!isControllingExpression(expr)) return;
        IType type = typeOf(expr);
        if (type == null) return;
        if (!isResolved(type)) return;
        if (isBoolean(type)) return;
        flag(ctx, expr, "implicit conversion in a controlling expression");
    }

    /** True when the expression controls a branch or a loop. */
    private static boolean isControllingExpression(IASTExpression expr) {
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
        return false;
    }

    private static IType typeOf(IASTExpression expr) {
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
