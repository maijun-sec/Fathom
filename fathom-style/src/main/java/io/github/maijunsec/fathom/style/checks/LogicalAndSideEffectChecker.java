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
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "logical-and-side-effect".
 *
 * <p>Detects: a right operand of &amp;&amp; or || with a side effect.</p>
 *
 * <p>The right operand of a short-circuit operator runs only when the left
 * operand lets it. A side effect there therefore happens conditionally, and
 * the reader has to work out when. The rule reports the operator.</p>
 */
public final class LogicalAndSideEffectChecker extends AbstractStyleCheck {

    public LogicalAndSideEffectChecker() {
        super("logical-and-side-effect", "right operand of a short-circuit operator has a side effect",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        int operator = binary.getOperator();
        if (operator != IASTBinaryExpression.op_logicalAnd
                && operator != IASTBinaryExpression.op_logicalOr) {
            return;
        }
        if (!hasSideEffect(binary.getOperand2())) return;
        flag(ctx, binary, "right operand of a short-circuit operator has a side effect");
    }

    /**
     * True when the subtree contains something that changes the state of the
     * program: a call, an assignment or an increment.
     */
    private static boolean hasSideEffect(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTFunctionCallExpression) return true;
        if (node instanceof IASTBinaryExpression binary
                && isAssignment(binary.getOperator())) {
            return true;
        }
        if (node instanceof IASTUnaryExpression unary && isIncrement(unary.getOperator())) {
            return true;
        }
        for (IASTNode child : node.getChildren()) {
            if (hasSideEffect(child)) return true;
        }
        return false;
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

    private static boolean isIncrement(int operator) {
        return operator == IASTUnaryExpression.op_prefixIncr
                || operator == IASTUnaryExpression.op_postFixIncr
                || operator == IASTUnaryExpression.op_prefixDecr
                || operator == IASTUnaryExpression.op_postFixDecr;
    }
}
