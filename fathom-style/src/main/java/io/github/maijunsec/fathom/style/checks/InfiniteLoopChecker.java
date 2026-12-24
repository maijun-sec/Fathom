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

import java.util.ArrayDeque;
import java.util.Deque;

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "infinite-loop".
 *
 * <p>Detects: a loop that can never end.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.0.2 - a controlling expression
 * should not be invariant. That clause is a Required one, so the rule is
 * Required too.</p>
 *
 * <p>This rule used to have a twin, {@code infinite-while}, that judged the
 * same defect under a second id. The twin was merged into this one: it
 * looked only at {@code while} statements, and it did not see a {@code goto}
 * or a {@code throw} as a way out of the loop, so it reported loops that
 * really could end.</p>
 *
 * <h2>What makes a loop endless</h2>
 * <p>The loop has no condition at all ({@code for (;;)}) or a condition
 * that is always true, and its body holds no way out: no {@code break}, no
 * {@code return}, no {@code goto} and no {@code throw}.</p>
 *
 * <p>The search for the way out stops at a nested loop and at a nested
 * switch: a {@code break} there leaves that construct, not this loop.</p>
 */
public final class InfiniteLoopChecker extends AbstractStyleCheck {

    public InfiniteLoopChecker() {
        super("infinite-loop", "loop that can never terminate",
              REQUIRED, IASTForStatement.class, IASTWhileStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        IASTStatement body;
        IASTExpression condition;
        if (node instanceof IASTForStatement statement) {
            body = statement.getBody();
            condition = statement.getConditionExpression();
        } else if (node instanceof IASTWhileStatement statement) {
            body = statement.getBody();
            condition = statement.getCondition();
        } else {
            return;
        }
        if (condition != null && !isAlwaysTrue(condition)) return;
        if (hasExit(body)) return;
        flag(ctx, node, "loop without a condition that can never terminate");
    }

    /** True when the condition is a constant true. */
    private static boolean isAlwaysTrue(IASTExpression condition) {
        if (!(condition instanceof IASTLiteralExpression literal)) return false;
        int kind = literal.getKind();
        if (kind == IASTLiteralExpression.lk_true) return true;
        if (kind != IASTLiteralExpression.lk_integer_constant) return false;
        Double value = numericValue(literal);
        return value != null && value != 0.0d;
    }

    /** The value of a numeric literal, or {@code null} when it has none. */
    private static Double numericValue(IASTLiteralExpression literal) {
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffix(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && digits.charAt(0) == '0'
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return (double) Long.parseLong(digits.substring(2), 16);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return (double) Long.parseLong(digits.substring(1), 8);
            }
            return (double) Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** True for the characters that suffix a numeric literal. */
    private static boolean isSuffix(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }

    /** True when the body of the loop holds a way out of it. */
    private static boolean hasExit(IASTStatement body) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(body, stack);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTBreakStatement) return true;
            if (node instanceof IASTReturnStatement) return true;
            if (node instanceof IASTGotoStatement) return true;
            if (isThrowStatement(node)) return true;
            if (node instanceof IASTForStatement
                    || node instanceof IASTWhileStatement
                    || node instanceof IASTDoStatement
                    || node instanceof IASTSwitchStatement
                    || node instanceof IASTFunctionDefinition) {
                // a break inside these leaves them, not this loop
                continue;
            }
            push(node, stack);
        }
        return false;
    }

    /** True when the node is a throw statement. */
    private static boolean isThrowStatement(IASTNode node) {
        if (!(node instanceof IASTExpressionStatement statement)) return false;
        IASTExpression expression = statement.getExpression();
        if (!(expression instanceof IASTUnaryExpression unary)) return false;
        return unary.getOperator() == IASTUnaryExpression.op_throw;
    }

    /** Push the children of a node onto the work stack. */
    private static void push(IASTNode node, Deque<IASTNode> stack) {
        if (node == null) return;
        IASTNode[] children;
        try {
            children = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (children == null) return;
        for (IASTNode child : children) {
            if (child != null) stack.push(child);
        }
    }
}
