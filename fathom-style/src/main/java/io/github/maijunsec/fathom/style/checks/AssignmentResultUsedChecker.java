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
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "assignment-result-used".
 *
 * <p>Detects: the result of an assignment operator used as a value.</p>
 *
 * <p>An assignment is an expression, so it can be nested inside another
 * expression. When that happens the value of the assignment is read, and the
 * reader has to work out which variable was written and what it now holds.
 * The rule reports an assignment whose value is used; an assignment that
 * stands on its own as a statement is fine.</p>
 */
public final class AssignmentResultUsedChecker extends AbstractStyleCheck {

    public AssignmentResultUsedChecker() {
        super("assignment-result-used", "result of an assignment used as a value",
                REQUIRED, IASTBinaryExpression.class, IASTExpressionStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (!isAssignment(binary.getOperator())) return;
        if (!isValueUsed(binary)) return;
        flag(ctx, binary, "result of an assignment used as a value");
    }

    /**
     * True when the value of the assignment is read by the enclosing
     * expression. An assignment that is the whole expression of a statement
     * discards its value and does not count.
     */
    private static boolean isValueUsed(IASTBinaryExpression binary) {
        IASTNode parent = binary.getParent();
        if (parent instanceof IASTExpressionStatement statement) {
            return statement.getExpression() != binary;
        }
        return true;
    }

    private static boolean isAssignment(int operator) {
        return operator == IASTBinaryExpression.op_assign
                || operator == IASTBinaryExpression.op_multiplyAssign
                || operator == IASTBinaryExpression.op_divideAssign
                || operator == IASTBinaryExpression.op_moduloAssign
                || operator == IASTBinaryExpression.op_plusAssign
                || operator == IASTBinaryExpression.op_minusAssign
                || operator == IASTBinaryExpression.op_shiftLeftAssign
                || operator == IASTBinaryExpression.op_shiftRightAssign
                || operator == IASTBinaryExpression.op_binaryAndAssign
                || operator == IASTBinaryExpression.op_binaryXorAssign
                || operator == IASTBinaryExpression.op_binaryOrAssign;
    }
}
