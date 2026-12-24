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

import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dangling-else".
 *
 * <p>Detects: an else that can bind to the wrong if.</p>
 *
 * <p>When the then branch of an if is another if that owns an else, and
 * the outer if has no else of its own, the else of the inner if looks
 * like it belongs to the outer one: the indentation says one thing and
 * the language says another. The rule reports the outer if.</p>
 */
public final class DanglingElseChecker extends AbstractStyleCheck {

    public DanglingElseChecker() {
        super("dangling-else", "else that binds to the wrong if",
              REQUIRED, IASTIfStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTIfStatement stmt)) return;
        if (stmt.getElseClause() != null) return;
        if (!(stmt.getThenClause() instanceof IASTIfStatement inner)) return;
        if (inner.getElseClause() == null) return;
        flag(ctx, stmt, "else of the nested if can bind to the wrong if");
    }
}
