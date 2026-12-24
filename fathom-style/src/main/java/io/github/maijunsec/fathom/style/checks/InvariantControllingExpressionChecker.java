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
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionList;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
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
 * Content-derived rule id: "invariant-controlling-expression".
 *
 * <p>Detects: a controlling expression whose value is a compile time
 * constant.</p>
 *
 * <p>The condition of an if, a while, a do or a for statement decides what
 * the code behind it does. When the condition is a constant the decision is
 * already made before the program runs, so the branch is either dead or the
 * loop never ends. The rule reports a condition that reads only compile time
 * constants: a literal, an enumerator, a constexpr variable, or a const
 * variable whose initial value is a constant.</p>
 *
 * <p>A loop whose body can break out of it is left alone: the break is an
 * exit of its own, so the constant condition does not make the loop endless.
 * A break that belongs to a nested loop or to a nested switch does not
 * count.</p>
 */
public final class InvariantControllingExpressionChecker extends AbstractStyleCheck {

    public InvariantControllingExpressionChecker() {
        super("invariant-controlling-expression", "controlling expression that is a constant",
              REQUIRED, IASTIfStatement.class, IASTWhileStatement.class,
              IASTDoStatement.class, IASTForStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTIfStatement stmt) {
            check(stmt.getConditionExpression(), null, stmt, ctx);
            return;
        }
        if (node instanceof IASTWhileStatement stmt) {
            check(stmt.getCondition(), stmt.getBody(), stmt, ctx);
            return;
        }
        if (node instanceof IASTDoStatement stmt) {
            check(stmt.getCondition(), stmt.getBody(), stmt, ctx);
            return;
        }
        if (node instanceof IASTForStatement stmt) {
            check(stmt.getConditionExpression(), stmt.getBody(), stmt, ctx);
        }
    }

    /**
     * A controlling expression that is a constant is a defect, unless the
     * statement is a loop whose body can leave the loop with a break.
     *
     * @param condition the controlling expression
     * @param body      the body of the loop, or {@code null} when the
     *                  statement is not a loop
     * @param owner     the statement the finding is placed on
     * @param ctx       the context of the file
     */
    private void check(IASTExpression condition,
                       IASTStatement body,
                       IASTNode owner,
                       StyleContext ctx) {
        if (condition == null) return;
        if (!isConstant(condition)) return;
        if (body != null && breaksOutOfLoop(body)) return;
        flag(ctx, owner, "controlling expression is a constant");
    }

    /**
     * True when the expression has the same value on every evaluation.
     *
     * <p>The value of an expression is fixed when every name it reads is a
     * compile time constant and it calls nothing: a call may return
     * something else every time.</p>
     */
    private static boolean isConstant(IASTNode node) {
        if (node == null) return true;
        if (node instanceof IASTLiteralExpression) return true;
        if (node instanceof IASTName name) return isConstantName(name);
        if (node instanceof IASTIdExpression id) {
            return id.getName() != null && isConstantName(id.getName());
        }
        if (node instanceof IASTFunctionCallExpression) return false;
        if (node instanceof IASTBinaryExpression bin) {
            return isConstant(bin.getOperand1()) && isConstant(bin.getOperand2());
        }
        if (node instanceof IASTUnaryExpression unary) {
            return isConstant(unary.getOperand());
        }
        if (node instanceof IASTConditionalExpression cond) {
            return isConstant(cond.getLogicalConditionExpression())
                    && isConstant(cond.getPositiveResultExpression())
                    && isConstant(cond.getNegativeResultExpression());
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
     * True when the body can leave the loop with a break of its own.
     *
     * <p>A break inside a nested loop or inside a nested switch belongs to
     * that construct, so the walk stops there.</p>
     */
    private static boolean breaksOutOfLoop(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTBreakStatement) return true;
        if (node instanceof IASTWhileStatement
                || node instanceof IASTDoStatement
                || node instanceof IASTForStatement
                || node instanceof IASTSwitchStatement) {
            return false;
        }
        for (IASTNode kid : node.getChildren()) {
            if (breaksOutOfLoop(kid)) return true;
        }
        return false;
    }
}
