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

import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "constant-condition".
 *
 * <p>Detects: a controlling expression that is a literal.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.0.2 - a controlling expression
 * should not be invariant.</p>
 *
 * <p>A literal condition - {@code if (42)}, {@code while (true)} - decides
 * the branch before the program runs. The branch is either dead or the loop
 * never ends, and in both cases the code around it is misleading.</p>
 *
 * <p>The rule fires for the condition of an {@code if}, a {@code while}, a
 * {@code do}, a {@code for} and the condition of a {@code ?:}. A
 * {@code for} without a condition has no controlling expression at all and
 * is left to the infinite-loop rule.</p>
 */
public final class ConstantConditionChecker extends AbstractStyleCheck {

    public ConstantConditionChecker() {
        super("constant-condition", "controlling expression that is a literal",
              ADVISORY, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expression)) return;
        if (!isControllingExpression(expression)) return;
        IASTExpression literal = unwrap(expression);
        if (!(literal instanceof IASTLiteralExpression value)) return;
        if (!isConstantKind(value.getKind())) return;
        flag(ctx, expression, "constant controlling expression: "
                + value.getRawSignature());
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
        if (parent instanceof IASTForStatement statement) {
            return statement.getConditionExpression() == expression;
        }
        if (parent instanceof IASTConditionalExpression conditional) {
            return conditional.getLogicalConditionExpression() == expression;
        }
        return false;
    }

    /** Look through the parentheses the parser keeps as a node. */
    private static IASTExpression unwrap(IASTExpression expression) {
        IASTExpression current = expression;
        while (current instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_bracketedPrimary) {
            IASTExpression operand = unary.getOperand();
            if (operand == null) return current;
            current = operand;
        }
        return current;
    }

    /** True for the literal kinds that fix the value of a condition. */
    private static boolean isConstantKind(int kind) {
        return kind == IASTLiteralExpression.lk_integer_constant
                || kind == IASTLiteralExpression.lk_float_constant
                || kind == IASTLiteralExpression.lk_char_constant
                || kind == IASTLiteralExpression.lk_true
                || kind == IASTLiteralExpression.lk_false
                || kind == IASTLiteralExpression.lk_nullptr;
    }
}
