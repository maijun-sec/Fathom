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
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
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
 * Content-derived rule id: "expression-always-true".
 *
 * <p>Detects: an expression whose value is always true.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 0.0.2 - a controlling expression
 * should not be invariant.</p>
 *
 * <h2>What is always true</h2>
 * <ul>
 *   <li>a comparison whose two operands are syntactically identical and
 *       whose operator is {@code ==}, {@code <=} or {@code >=} - the
 *       comparison holds for every value;</li>
 *   <li>a comparison whose two operands are compile time constants and whose
 *       result holds - {@code LIMIT > 0} for a {@code LIMIT} of 100;</li>
 *   <li>a logical {@code &&} whose operands are all always true, and a
 *       logical {@code ||} with an operand that is always true.</li>
 * </ul>
 *
 * <p>A bare literal is not judged here: {@code true} is a constant
 * condition, and the constant-condition rule owns that shape. The rule
 * therefore judges the expressions that compute their truth value.</p>
 *
 * <p>The rule only reports an expression that is used as a truth value: the
 * condition of a statement or an operand of {@code &&}, {@code ||} or
 * {@code !}. A number that is used as a number - a constant initialiser,
 * for instance - is not an always-true expression. A loop whose body can
 * leave the loop is left alone, the way the constant-condition rule leaves
 * it alone.</p>
 */
public final class ExpressionAlwaysTrueChecker extends AbstractStyleCheck {

    public ExpressionAlwaysTrueChecker() {
        super("expression-always-true", "expression that is always true",
              ADVISORY, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expression)) return;
        if (!isBooleanContext(expression)) return;
        if (!isAlwaysTrue(unwrap(expression))) return;
        if (loopCanExit(expression)) return;
        flag(ctx, expression, "expression is always true: "
                + StyleContext.textOf(expression));
    }

    /** True for the expressions whose value is true on every execution. */
    private static boolean isAlwaysTrue(IASTExpression expression) {
        if (!(expression instanceof IASTBinaryExpression binary)) return false;
        int operator = binary.getOperator();
        if (operator == IASTBinaryExpression.op_logicalAnd) {
            return isAlwaysTrue(unwrap(binary.getOperand1()))
                    && isAlwaysTrue(unwrap(binary.getOperand2()));
        }
        if (operator == IASTBinaryExpression.op_logicalOr) {
            return isAlwaysTrue(unwrap(binary.getOperand1()))
                    || isAlwaysTrue(unwrap(binary.getOperand2()));
        }
        if (!isComparison(operator)) return false;
        if (sameOperands(binary)) {
            // x == x, x <= x and x >= x hold for every value of x
            return operator == IASTBinaryExpression.op_equals
                    || operator == IASTBinaryExpression.op_lessEqual
                    || operator == IASTBinaryExpression.op_greaterEqual;
        }
        return constantComparisonHolds(binary);
    }

    /** True for the operators that compare two values. */
    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals
                || operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_greaterEqual;
    }

    /** True when the two operands of a comparison are the same text. */
    private static boolean sameOperands(IASTBinaryExpression binary) {
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (left == null || right == null) return false;
        String leftText = text(left);
        String rightText = text(right);
        return !leftText.isEmpty() && leftText.equals(rightText);
    }

    /**
     * True when both operands of the comparison are compile time constants
     * and the comparison holds.
     */
    private static boolean constantComparisonHolds(IASTBinaryExpression binary) {
        Double left = constantValue(binary.getOperand1());
        Double right = constantValue(binary.getOperand2());
        if (left == null || right == null) return false;
        int operator = binary.getOperator();
        if (operator == IASTBinaryExpression.op_equals) {
            return left.doubleValue() == right.doubleValue();
        }
        if (operator == IASTBinaryExpression.op_notequals) {
            return left.doubleValue() != right.doubleValue();
        }
        if (operator == IASTBinaryExpression.op_lessThan) {
            return left < right;
        }
        if (operator == IASTBinaryExpression.op_lessEqual) {
            return left <= right;
        }
        if (operator == IASTBinaryExpression.op_greaterThan) {
            return left > right;
        }
        if (operator == IASTBinaryExpression.op_greaterEqual) {
            return left >= right;
        }
        return false;
    }

    /**
     * The value of a compile time constant expression, or {@code null} when
     * the expression has no value the compiler knows.
     */
    private static Double constantValue(IASTExpression expression) {
        IASTExpression expr = unwrap(expression);
        if (expr instanceof IASTLiteralExpression literal) {
            int kind = literal.getKind();
            if (kind == IASTLiteralExpression.lk_integer_constant
                    || kind == IASTLiteralExpression.lk_float_constant) {
                return numericValue(literal);
            }
            return null;
        }
        if (expr instanceof IASTIdExpression id) {
            return id.getName() == null ? null : constantValueOf(id.getName());
        }
        if (expr instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_minus) {
            Double value = constantValue(unary.getOperand());
            return value == null ? null : -value;
        }
        return null;
    }

    /** The value of a name that stands for a compile time constant. */
    private static Double constantValueOf(IASTName name) {
        Object binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (binding instanceof IEnumerator enumerator) {
            return numberOf(enumerator.getValue());
        }
        if (!(binding instanceof IVariable variable)) return null;
        if (!isCompileTimeConstant(variable)) return null;
        try {
            return numberOf(variable.getInitialValue());
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** True when the variable cannot change after its initialisation. */
    private static boolean isCompileTimeConstant(IVariable variable) {
        if (variable instanceof ICPPVariable cpp && cpp.isConstexpr()) return true;
        try {
            return isConstQualified(variable.getType());
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** True when the type carries a const qualifier. */
    private static boolean isConstQualified(IType type) {
        return type instanceof IQualifierType qualifier && qualifier.isConst();
    }

    /** The number a value holds, or {@code null} when it holds none. */
    private static Double numberOf(IValue value) {
        if (value == null) return null;
        try {
            Number number = value.numberValue();
            return number == null ? null : Double.valueOf(number.doubleValue());
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** True when the expression is used as a truth value. */
    private static boolean isBooleanContext(IASTExpression expression) {
        if (isControllingExpression(expression)) return true;
        IASTNode parent = expression.getParent();
        if (parent instanceof IASTBinaryExpression binary) {
            int operator = binary.getOperator();
            return operator == IASTBinaryExpression.op_logicalAnd
                    || operator == IASTBinaryExpression.op_logicalOr;
        }
        if (parent instanceof IASTUnaryExpression unary) {
            return unary.getOperator() == IASTUnaryExpression.op_not;
        }
        return false;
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

    /** The text of an expression, with the whitespace collapsed. */
    private static String text(IASTExpression expression) {
        String raw = expression.getRawSignature();
        if (raw == null) return "";
        return raw.replaceAll("\\s+", " ").trim();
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
            if (digits.indexOf('.') >= 0 || digits.indexOf('e') >= 0
                    || digits.indexOf('E') >= 0) {
                return Double.parseDouble(digits);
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
        return c == 'u' || c == 'U' || c == 'l' || c == 'L' || c == 'f' || c == 'F';
    }
}
