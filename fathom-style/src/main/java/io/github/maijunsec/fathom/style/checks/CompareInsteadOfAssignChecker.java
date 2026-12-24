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
 * Content-derived rule id: "compare-instead-of-assign".
 *
 * <p>Detects: a comparison used as a whole statement - {@code x == y;} where
 * {@code x = y;} was meant.</p>
 *
 * <p>The value of the comparison is computed and thrown away, so the
 * statement does nothing at all. Almost always the assignment operator was
 * typed where the comparison operator was meant.</p>
 */
public final class CompareInsteadOfAssignChecker extends AbstractStyleCheck {

    public CompareInsteadOfAssignChecker() {
        super("compare-instead-of-assign", "comparison used where an assignment was meant",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (!isComparison(binary.getOperator())) return;
        IASTNode parent = binary.getParent();
        if (!(parent instanceof IASTExpressionStatement statement)) return;
        if (statement.getExpression() != binary) return;
        if (isComparison(binary.getOperand1()) || isComparison(binary.getOperand2())) {
            // an operand that is a comparison is a template argument list
            // that the parser could not resolve, not a comparison
            return;
        }
        flag(ctx, binary, "comparison used as a statement: "
                + binary.getRawSignature());
    }

    /** True for the six comparison operators. */
    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals
                || operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterEqual;
    }

    /** True when the expression is a comparison. */
    private static boolean isComparison(IASTExpression expression) {
        if (!(expression instanceof IASTBinaryExpression binary)) return false;
        return isComparison(binary.getOperator());
    }
}
