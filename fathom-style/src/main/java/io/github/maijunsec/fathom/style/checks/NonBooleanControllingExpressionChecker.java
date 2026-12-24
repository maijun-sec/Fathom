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

import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "non-boolean-controlling-expression".
 *
 * <p>Detects: a controlling expression that is not of boolean type.</p>
 *
 * <p>When the condition of an {@code if}, {@code while}, {@code do} or
 * {@code for} is a number, the test asks for a conversion the reader
 * has to supply: is zero false and every other value true, or is the
 * value compared against something else? The rule reports an expression
 * whose type is a basic type other than boolean; an expression whose
 * type the front end cannot resolve is left alone.</p>
 */
public final class NonBooleanControllingExpressionChecker extends AbstractStyleCheck {

    public NonBooleanControllingExpressionChecker() {
        super("non-boolean-controlling-expression", "controlling expression that is not of boolean type",
              REQUIRED, IASTIfStatement.class, IASTForStatement.class,
              IASTWhileStatement.class, IASTDoStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        IASTExpression condition = conditionOf(node);
        if (condition == null) return;
        IType type = condition.getExpressionType();
        if (!(type instanceof IBasicType basic)) return;
        if (basic.getKind() == IBasicType.Kind.eBoolean) return;
        flag(ctx, node, "controlling expression is not of boolean type");
    }

    /** The controlling expression of the statement, or null. */
    private static IASTExpression conditionOf(IASTNode node) {
        if (node instanceof IASTIfStatement stmt) return stmt.getConditionExpression();
        if (node instanceof IASTWhileStatement stmt) return stmt.getCondition();
        if (node instanceof IASTDoStatement stmt) return stmt.getCondition();
        if (node instanceof IASTForStatement stmt) return stmt.getConditionExpression();
        return null;
    }
}
