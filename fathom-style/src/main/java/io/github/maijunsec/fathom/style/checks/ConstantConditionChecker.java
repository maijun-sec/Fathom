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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionList;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.IEnumerator;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.IValue;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "constant-condition".
 *
 * <p>Detects: a controlling expression whose value is fixed before the
 * program runs.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.0.2 - a controlling expression
 * should not be invariant.</p>
 *
 * <h2>What the rule judges</h2>
 * <p>The condition of an {@code if}, a {@code while}, a {@code do}, a
 * {@code for} and the condition of a {@code ?:} decide what the code
 * behind them does. When the condition reads nothing but compile time
 * constants - a literal, an enumerator, a {@code constexpr} variable, a
 * {@code const} variable with a constant initial value, or an expression
 * over them - the decision is already made before the program starts: the
 * branch is dead, or the loop never ends.</p>
 *
 * <p>A loop whose body can leave the loop is left alone. A {@code break}, a
 * {@code return}, a {@code goto} and a {@code throw} all leave the loop, so
 * the constant condition does not make the loop endless - the
 * {@code while (true)} idiom with a break is the accepted form.</p>
 *
 * <p>The finding sits on the condition itself.</p>
 */
public final class ConstantConditionChecker extends AbstractStyleCheck {

    public ConstantConditionChecker() {
        super("constant-condition", "controlling expression that is a constant",
              ADVISORY, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expression)) return;
        if (!isControllingExpression(expression)) return;
        if (!isConstant(unwrap(expression))) return;
        if (loopCanExit(expression)) return;
        flag(ctx, expression, "constant controlling expression: "
                + StyleContext.textOf(expression));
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

    /**
     * True when the expression has the same value on every evaluation.
     *
     * <p>The value of an expression is fixed when every name it reads is a
     * compile time constant and it calls nothing: a call may return
     * something else every time.</p>
     */
    private static boolean isConstant(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTLiteralExpression literal) {
            return isConstantKind(literal.getKind());
        }
        if (node instanceof IASTName name) return isConstantName(name);
        if (node instanceof IASTIdExpression id) {
            return id.getName() != null && isConstantName(id.getName());
        }
        if (node instanceof IASTFunctionCallExpression) return false;
        if (node instanceof IASTBinaryExpression binary) {
            return isConstant(binary.getOperand1()) && isConstant(binary.getOperand2());
        }
        if (node instanceof IASTUnaryExpression unary) {
            if (unary.getOperator() == IASTUnaryExpression.op_amper) return false;
            return isConstant(unary.getOperand());
        }
        if (node instanceof IASTConditionalExpression conditional) {
            return isConstant(conditional.getLogicalConditionExpression())
                    && isConstant(conditional.getPositiveResultExpression())
                    && isConstant(conditional.getNegativeResultExpression());
        }
        if (node instanceof IASTCastExpression cast) {
            return isConstant(cast.getOperand());
        }
        if (node instanceof IASTExpressionList list) {
            for (IASTExpression expression : list.getExpressions()) {
                if (!isConstant(expression)) return false;
            }
            return true;
        }
        return false;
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

    /** True when the name stands for a compile time constant. */
    private static boolean isConstantName(IASTName name) {
        Object binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return false;
        }
        if (binding == null) return false;
        if (binding instanceof IEnumerator) return true;
        if (!(binding instanceof IVariable variable)) return false;
        if (variable instanceof ICPPVariable cpp && cpp.isConstexpr()) return true;
        if (!isConstQualified(variable.getType())) return false;
        return hasConstantInitialValue(variable);
    }

    /** True when the type carries a const qualifier. */
    private static boolean isConstQualified(IType type) {
        return type instanceof IQualifierType qualifier && qualifier.isConst();
    }

    /** True when the variable was initialised with a constant value. */
    private static boolean hasConstantInitialValue(IVariable variable) {
        try {
            IValue value = variable.getInitialValue();
            return value != null && value.numberValue() != null;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /**
     * True when the expression is the condition of a loop whose body can
     * leave the loop.
     */
    private static boolean loopCanExit(IASTExpression expression) {
        IASTStatement body = null;
        IASTNode parent = expression.getParent();
        if (parent instanceof IASTWhileStatement statement) {
            body = statement.getBody();
        } else if (parent instanceof IASTDoStatement statement) {
            body = statement.getBody();
        } else if (parent instanceof IASTForStatement statement) {
            body = statement.getBody();
        }
        if (body == null) return false;
        return hasExit(body);
    }

    /**
     * True when the body of the loop holds a way out of it.
     *
     * <p>The search stops at a nested loop, at a nested switch and at a
     * nested function: a {@code break} there leaves that construct, not
     * this loop.</p>
     */
    private static boolean hasExit(IASTNode body) {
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
