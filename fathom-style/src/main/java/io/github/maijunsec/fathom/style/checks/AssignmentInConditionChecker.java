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
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "assignment-in-condition".
 *
 * <p>Detects: an assignment used as a controlling expression.</p>
 *
 * <p>The controlling expression of an {@code if}, {@code while},
 * {@code do}, {@code for} or {@code switch} decides the branch without
 * the reader noticing the side effect. The rule looks for an assignment
 * anywhere inside such an expression and reports the expression itself.</p>
 */
public final class AssignmentInConditionChecker extends AbstractStyleCheck {

    public AssignmentInConditionChecker() {
        super("assignment-in-condition", "assignment used as a controlling expression",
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
        if (!containsAssignment(expr)) return;
        flag(ctx, expr, "assignment used as a controlling expression");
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

    /** True when the expression tree contains an assignment. */
    private static boolean containsAssignment(IASTExpression expr) {
        if (expr instanceof IASTBinaryExpression bin && isAssignment(bin.getOperator())) {
            return true;
        }
        for (IASTNode kid : expr.getChildren()) {
            if (kid instanceof IASTExpression sub && containsAssignment(sub)) {
                return true;
            }
        }
        return false;
    }

    /** True for the plain and the compound assignment operators. */
    private static boolean isAssignment(int operator) {
        return operator == IASTBinaryExpression.op_assign
                || operator == IASTBinaryExpression.op_plusAssign
                || operator == IASTBinaryExpression.op_minusAssign
                || operator == IASTBinaryExpression.op_multiplyAssign
                || operator == IASTBinaryExpression.op_divideAssign
                || operator == IASTBinaryExpression.op_moduloAssign
                || operator == IASTBinaryExpression.op_shiftLeftAssign
                || operator == IASTBinaryExpression.op_shiftRightAssign
                || operator == IASTBinaryExpression.op_binaryAndAssign
                || operator == IASTBinaryExpression.op_binaryXorAssign
                || operator == IASTBinaryExpression.op_binaryOrAssign;
    }
}
