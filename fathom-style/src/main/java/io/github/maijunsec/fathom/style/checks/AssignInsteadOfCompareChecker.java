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
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "assign-instead-of-compare".
 *
 * <p>Detects: an assignment whose value is used as the truth value of a
 * controlling expression - {@code if (x = y)} where {@code if (x == y)} was
 * meant.</p>
 *
 * <h2>How the rule is scoped</h2>
 * <p>The rule fires when the assignment <em>is</em> the controlling
 * expression of an {@code if}, a {@code while}, a {@code do} or the condition
 * of a {@code ?:}. An assignment that is compared against something else
 * ({@code if ((x = y) > 0)}) does not use the assigned value as a truth
 * value and is left to the broader assignment-in-condition rule.</p>
 */
public final class AssignInsteadOfCompareChecker extends AbstractStyleCheck {

    public AssignInsteadOfCompareChecker() {
        super("assign-instead-of-compare", "assignment used where a comparison was meant",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        if (!isControllingExpression(binary)) return;
        flag(ctx, binary, "assignment used as a controlling expression: "
                + binary.getRawSignature());
    }

    /** True when the expression is the condition of a statement. */
    private static boolean isControllingExpression(IASTExpression expression) {
        IASTNode parent = expression.getParent();
        if (parent instanceof IASTIfStatement statement) {
            return statement.getConditionExpression() == expression;
        }
        if (parent instanceof IASTWhileStatement statement) {
            return statement.getCondition() == expression;
        }
        if (parent instanceof IASTDoStatement statement) {
            return statement.getCondition() == expression;
        }
        if (parent instanceof IASTConditionalExpression conditional) {
            return conditional.getLogicalConditionExpression() == expression;
        }
        return false;
    }
}
