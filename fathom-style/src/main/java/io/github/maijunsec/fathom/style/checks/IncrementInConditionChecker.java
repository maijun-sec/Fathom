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

import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "increment-in-condition".
 *
 * <p>Detects: an increment or a decrement used as a controlling
 * expression.</p>
 *
 * <p>The controlling expression of an {@code if}, {@code while},
 * {@code do}, {@code for} or {@code switch} decides the branch; an
 * increment inside it hides the change of the counter behind the test.
 * The rule looks for such an operator anywhere inside the controlling
 * expression and reports the expression itself.</p>
 */
public final class IncrementInConditionChecker extends AbstractStyleCheck {

    public IncrementInConditionChecker() {
        super("increment-in-condition", "increment or decrement used as a controlling expression",
              REQUIRED, IASTExpression.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (!isControllingExpression(expr)) return;
        if (!containsIncrement(expr)) return;
        flag(ctx, expr, "increment or decrement used as a controlling expression");
    }

    /** True when the expression is the controlling expression of a statement. */
    private static boolean isControllingExpression(IASTExpression expr) {
        IASTNode parent = expr.getParent();
        if (parent instanceof IASTIfStatement s) {
            return s.getConditionExpression() == expr;
        }
        if (parent instanceof IASTWhileStatement s) {
            return s.getCondition() == expr;
        }
        if (parent instanceof IASTDoStatement s) {
            return s.getCondition() == expr;
        }
        if (parent instanceof IASTForStatement s) {
            return s.getConditionExpression() == expr;
        }
        if (parent instanceof IASTSwitchStatement s) {
            return s.getControllerExpression() == expr;
        }
        return false;
    }

    /** True when the expression tree contains an increment or a decrement. */
    private static boolean containsIncrement(IASTExpression expr) {
        if (expr instanceof IASTUnaryExpression un && isIncrement(un.getOperator())) {
            return true;
        }
        for (IASTNode kid : expr.getChildren()) {
            if (kid instanceof IASTExpression sub && containsIncrement(sub)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIncrement(int operator) {
        return operator == IASTUnaryExpression.op_prefixIncr
                || operator == IASTUnaryExpression.op_postFixIncr
                || operator == IASTUnaryExpression.op_prefixDecr
                || operator == IASTUnaryExpression.op_postFixDecr;
    }
}
