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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionList;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "redundant-parentheses".
 *
 * <p>Detects: parentheses around an expression that does not need
 * them.</p>
 *
 * <p>The front end keeps a parenthesised expression as a bracketed
 * primary, so the parentheses are visible in the tree. They are redundant
 * when the context already gives the expression the meaning it has
 * inside the parentheses: a statement, an initialiser, a controlling
 * expression, a return value or a call argument, and when they only
 * repeat the precedence the context imposes anyway.</p>
 */
public final class RedundantParenthesesChecker extends AbstractStyleCheck {

    /** The precedence of the comma operator; the lowest one there is. */
    private static final int COMMA_PRECEDENCE = 0;
    /** The precedence of the assignment operators. */
    private static final int ASSIGNMENT_PRECEDENCE = 1;
    /** The precedence of a unary operator. */
    private static final int UNARY_PRECEDENCE = 13;
    /** The precedence of a primary expression. */
    private static final int PRIMARY_PRECEDENCE = 14;

    public RedundantParenthesesChecker() {
        super("redundant-parentheses", "parentheses around an expression that does not need them",
              REQUIRED, IASTExpression.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression unary)) return;
        if (unary.getOperator() != IASTUnaryExpression.op_bracketedPrimary) return;
        IASTExpression inner = unary.getOperand();
        if (inner == null) return;
        if (!isRedundant(unary, inner)) return;
        flag(ctx, unary, "parentheses around the expression are redundant");
    }

    /** True when the parentheses around the expression can be dropped. */
    private static boolean isRedundant(IASTUnaryExpression bracketed, IASTExpression inner) {
        IASTNode parent = bracketed.getParent();
        if (parent == null) return false;
        if (parent instanceof IASTBinaryExpression bin) {
            if (bin.getOperand1() != bracketed && bin.getOperand2() != bracketed) return false;
            return precedence(inner) >= precedence(bin.getOperator());
        }
        if (parent instanceof IASTUnaryExpression) {
            return precedence(inner) >= UNARY_PRECEDENCE;
        }
        if (parent instanceof IASTExpressionStatement) {
            return precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTInitializer) {
            return precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTReturnStatement) {
            return precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTFunctionCallExpression call) {
            return isArgument(call, bracketed) && precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTIfStatement s) {
            return s.getConditionExpression() == bracketed
                    && precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTWhileStatement s) {
            return s.getCondition() == bracketed
                    && precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTDoStatement s) {
            return s.getCondition() == bracketed
                    && precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTForStatement s) {
            return s.getConditionExpression() == bracketed
                    && precedence(inner) > COMMA_PRECEDENCE;
        }
        if (parent instanceof IASTSwitchStatement s) {
            return s.getControllerExpression() == bracketed
                    && precedence(inner) > COMMA_PRECEDENCE;
        }
        return false;
    }

    /** True when the expression is one of the arguments of the call. */
    private static boolean isArgument(IASTFunctionCallExpression call, IASTNode node) {
        for (IASTInitializerClause argument : call.getArguments()) {
            if (argument == node) return true;
        }
        return false;
    }

    /** The precedence of an expression; a higher value binds tighter. */
    private static int precedence(IASTExpression expression) {
        if (expression instanceof IASTExpressionList) {
            // The comma operator binds looser than every other operator.
            return COMMA_PRECEDENCE;
        }
        if (expression instanceof IASTBinaryExpression bin) {
            return precedence(bin.getOperator());
        }
        if (expression instanceof IASTUnaryExpression unary) {
            if (unary.getOperator() == IASTUnaryExpression.op_bracketedPrimary) {
                IASTExpression inner = unary.getOperand();
                return inner == null ? PRIMARY_PRECEDENCE : precedence(inner);
            }
            return UNARY_PRECEDENCE;
        }
        return PRIMARY_PRECEDENCE;
    }

    /** The precedence of a binary operator; a higher value binds tighter. */
    private static int precedence(int operator) {
        switch (operator) {
            case IASTBinaryExpression.op_assign:
            case IASTBinaryExpression.op_plusAssign:
            case IASTBinaryExpression.op_minusAssign:
            case IASTBinaryExpression.op_multiplyAssign:
            case IASTBinaryExpression.op_divideAssign:
            case IASTBinaryExpression.op_moduloAssign:
            case IASTBinaryExpression.op_shiftLeftAssign:
            case IASTBinaryExpression.op_shiftRightAssign:
            case IASTBinaryExpression.op_binaryAndAssign:
            case IASTBinaryExpression.op_binaryXorAssign:
            case IASTBinaryExpression.op_binaryOrAssign:
                return ASSIGNMENT_PRECEDENCE;
            case IASTBinaryExpression.op_logicalOr:
                return 3;
            case IASTBinaryExpression.op_logicalAnd:
                return 4;
            case IASTBinaryExpression.op_binaryOr:
                return 5;
            case IASTBinaryExpression.op_binaryXor:
                return 6;
            case IASTBinaryExpression.op_binaryAnd:
                return 7;
            case IASTBinaryExpression.op_equals:
            case IASTBinaryExpression.op_notequals:
                return 8;
            case IASTBinaryExpression.op_lessThan:
            case IASTBinaryExpression.op_greaterThan:
            case IASTBinaryExpression.op_lessEqual:
            case IASTBinaryExpression.op_greaterEqual:
                return 9;
            case IASTBinaryExpression.op_shiftLeft:
            case IASTBinaryExpression.op_shiftRight:
                return 10;
            case IASTBinaryExpression.op_plus:
            case IASTBinaryExpression.op_minus:
                return 11;
            case IASTBinaryExpression.op_multiply:
            case IASTBinaryExpression.op_divide:
            case IASTBinaryExpression.op_modulo:
                return 12;
            default:
                return PRIMARY_PRECEDENCE;
        }
    }
}
