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
 * Content-derived rule id: "overload-logical".
 *
 * <p>Detects: an overload of {@code operator&amp;&amp;} or
 * {@code operator||}.</p>
 *
 * <p>The logical operators are the one place in the language where the
 * right operand may not be evaluated at all, and the overload cannot keep
 * that promise: the operands are values by the time the operator is
 * called. An expression that reads like a short circuit then behaves like
 * an ordinary call, and the difference is invisible at the call site.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 16.5.1 asks for:
 * {@code operator&amp;&amp;} and {@code operator||} shall not be
 * overloaded.</p>
 */
public final class OverloadLogicalChecker extends AbstractStyleCheck {

    public OverloadLogicalChecker() {
        super("overload-logical", "overload of operator&& or operator||",
              REQUIRED, ICPPASTOperatorName.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTOperatorName op)) return;
        if (!isLogicalOperator(op)) return;
        flag(ctx, node, "operator&& or operator|| shall not be overloaded");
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
