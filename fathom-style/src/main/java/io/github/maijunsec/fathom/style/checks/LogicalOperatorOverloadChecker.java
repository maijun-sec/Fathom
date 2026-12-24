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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "logical-operator-overload".
 *
 * <p>Detects: an overload of {@code operator&amp;&amp;} or
 * {@code operator||}.</p>
 *
 * <p>The logical operators short-circuit: the right operand is not
 * evaluated when the left one already decides the result. An overload
 * cannot short-circuit, because the operands are values by the time the
 * operator is called. Code that reads
 * {@code a &amp;&amp; b} therefore no longer says "b is only looked at when
 * a holds", and the difference between the two is invisible at the call
 * site.</p>
 *
 * <p>The safe form is a named member function, which keeps the question
 * "is b evaluated" out of the expression.</p>
 */
public final class LogicalOperatorOverloadChecker extends AbstractStyleCheck {

    public LogicalOperatorOverloadChecker() {
        super("logical-operator-overload",
              "operator&& or operator|| overloading (short-circuits cannot fire)",
              REQUIRED, ICPPASTOperatorName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTOperatorName op)) return;
        if (!isLogicalOperator(op)) return;
        flag(ctx, node, "operator&& or operator|| overload: the short circuit cannot fire");
    }

    /** Whether the operator is the logical and or the logical or. */
    private static boolean isLogicalOperator(ICPPASTOperatorName op) {
        char[] chars = op.toCharArray();
        if (chars == null) return false;
        String identifier = new String(chars).trim();
        if (!identifier.startsWith("operator")) return false;
        String symbol = identifier.substring("operator".length()).trim();
        return "&&".equals(symbol) || "||".equals(symbol);
    }
}
