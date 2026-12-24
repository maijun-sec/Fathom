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

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "duplicate-condition".
 *
 * <p>Detects: a branch whose condition is the condition of an enclosing
 * branch.</p>
 *
 * <p>An {@code else if} that repeats the condition of the {@code if} it
 * hangs on is almost always a copy-paste slip: the second branch can never
 * be taken, because the first one already handled that condition.</p>
 *
 * <p>The conditions are compared by their text, with the whitespace
 * collapsed, so {@code (x > 0)} and {@code x > 0} count as the same
 * condition.</p>
 */
public final class DuplicateConditionChecker extends AbstractStyleCheck {

    public DuplicateConditionChecker() {
        super("duplicate-condition", "two branches with the same condition",
              REQUIRED, IASTIfStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTIfStatement statement)) return;
        IASTExpression condition = statement.getConditionExpression();
        if (condition == null) return;
        String text = text(condition);
        if (text.isEmpty()) return;
        for (IASTNode cur = statement.getParent(); cur != null; cur = cur.getParent()) {
            if (!(cur instanceof IASTIfStatement enclosing)) continue;
            IASTExpression outer = enclosing.getConditionExpression();
            if (outer == null) continue;
            if (!text.equals(text(outer))) continue;
            flag(ctx, statement, "condition repeats the enclosing branch: " + text);
            return;
        }
    }

    /** The text of an expression, with the whitespace collapsed. */
    private static String text(IASTExpression expression) {
        String raw = expression.getRawSignature();
        if (raw == null) return "";
        return raw.replaceAll("\\s+", " ").trim();
    }
}
