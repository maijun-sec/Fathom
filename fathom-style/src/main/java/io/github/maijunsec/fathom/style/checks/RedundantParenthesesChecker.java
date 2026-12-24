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
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "redundant-parentheses".
 *
 * <p>Detects: an expression that mixes operators of different precedence
 * without parentheses.</p>
 *
 * <p>The precedence of an operator is part of the meaning of an expression,
 * so an expression that combines two operators of different precedence only
 * reads well when the grouping is spelled out. The rule reports a binary
 * expression whose operand uses an operator of a different precedence than
 * the expression itself, when that operand carries no parentheses.</p>
 *
 * <p>An operand that is parenthesised states its own grouping and is left
 * alone, and so is an expression whose operands all use the same precedence.
 * Only the outermost expression of a nest is reported, so one ambiguous
 * expression yields one finding.</p>
 */
public final class RedundantParenthesesChecker extends AbstractStyleCheck {

    public RedundantParenthesesChecker() {
        super("redundant-parentheses", "expression that mixes precedence without parentheses",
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
        if (!mixesPrecedence(bin)) return;
        if (coveredByOuterExpression(bin)) return;
        flag(ctx, bin, "the precedence of the operators is not made explicit");
    }

    /**
     * True when an operand of the expression uses an operator of a different
     * precedence than the expression itself.
     */
    private static boolean mixesPrecedence(IASTBinaryExpression bin) {
        int own = precedenceOfOperator(bin.getOperator());
        if (own < 0) return false;
        return usesOtherPrecedence(bin.getOperand1(), own)
                || usesOtherPrecedence(bin.getOperand2(), own);
    }

    /**
     * True when the operand is an operator of a different precedence that is
     * not parenthesised.
     *
     * <p>A parenthesised operand is a bracketed primary in the tree, not a
     * binary expression, so it never reaches this test: the parentheses
     * already state the grouping.</p>
     */
    private static boolean usesOtherPrecedence(IASTExpression operand, int own) {
        if (!(operand instanceof IASTBinaryExpression other)) return false;
        int precedence = precedenceOfOperator(other.getOperator());
        if (precedence < 0) return false;
        return precedence != own;
    }

    /**
     * True when an expression around this one mixes the precedence as well.
     *
     * <p>Only the outermost expression of a nest is reported, so that one
     * ambiguous expression yields one finding.</p>
     */
    private static boolean coveredByOuterExpression(IASTNode node) {
        for (IASTNode parent = node.getParent(); parent != null; parent = parent.getParent()) {
            if (parent instanceof IASTBinaryExpression outer && mixesPrecedence(outer)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The precedence of an operator; a higher value binds tighter.
     *
     * <p>An operator the rule does not judge - the assignment operators
     * above all - has no precedence here and is reported as {@code -1}.</p>
     */
    private static int precedenceOfOperator(int operator) {
        switch (operator) {
            case IASTBinaryExpression.op_multiply:
            case IASTBinaryExpression.op_divide:
            case IASTBinaryExpression.op_modulo:
                return 12;
            case IASTBinaryExpression.op_plus:
            case IASTBinaryExpression.op_minus:
                return 11;
            case IASTBinaryExpression.op_shiftLeft:
            case IASTBinaryExpression.op_shiftRight:
                return 10;
            case IASTBinaryExpression.op_lessThan:
            case IASTBinaryExpression.op_greaterThan:
            case IASTBinaryExpression.op_lessEqual:
            case IASTBinaryExpression.op_greaterEqual:
                return 9;
            case IASTBinaryExpression.op_equals:
            case IASTBinaryExpression.op_notequals:
                return 8;
            case IASTBinaryExpression.op_binaryAnd:
                return 7;
            case IASTBinaryExpression.op_binaryXor:
                return 6;
            case IASTBinaryExpression.op_binaryOr:
                return 5;
            case IASTBinaryExpression.op_logicalAnd:
                return 4;
            case IASTBinaryExpression.op_logicalOr:
                return 3;
            default:
                return -1;
        }
    }
}
