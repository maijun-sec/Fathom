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
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "redundant-logical-and".
 *
 * <p>Detects: an explicit logical and between two boolean operands.</p>
 *
 * <p>When both operands already carry the boolean type, the short
 * circuit operator buys nothing: the operands are values, not
 * expressions with side effects, and the reader has to check the types to
 * learn that the test is a plain conjunction. The rule reports the
 * operator; an operator between operands that are not boolean is left
 * alone.</p>
 */
public final class RedundantLogicalAndChecker extends AbstractStyleCheck {

    public RedundantLogicalAndChecker() {
        super("redundant-logical-and", "explicit logical and between two boolean operands",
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
        if (bin.getOperator() != IASTBinaryExpression.op_logicalAnd) return;
        if (!isBoolean(bin.getOperand1()) || !isBoolean(bin.getOperand2())) return;
        flag(ctx, bin, "explicit logical and between two boolean operands");
    }

    /** True when the expression is known to be of boolean type. */
    private static boolean isBoolean(IASTExpression expression) {
        if (expression == null) return false;
        IType type = expression.getExpressionType();
        if (!(type instanceof IBasicType basic)) return false;
        return basic.getKind() == IBasicType.Kind.eBoolean;
    }
}
