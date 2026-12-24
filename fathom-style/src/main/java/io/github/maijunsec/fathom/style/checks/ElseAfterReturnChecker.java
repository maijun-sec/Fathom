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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "else-after-return".
 *
 * <p>Detects: the else branch of an if statement whose then branch
 * returns.</p>
 *
 * <p>When the then branch returns, the else branch is the only way out of
 * the if, so the two branches are not symmetric and the else is better
 * written as a statement that follows the if.</p>
 */
public final class ElseAfterReturnChecker extends AbstractStyleCheck {

    public ElseAfterReturnChecker() {
        super("else-after-return", "else branch after a returning then branch",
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
        if (stmt.getElseClause() == null) return;
        if (!endsWithReturn(stmt.getThenClause())) return;
        flag(ctx, stmt, "else branch of an if whose then branch returns");
    }

    /** True when the statement cannot fall through to its successor. */
    private static boolean endsWithReturn(IASTStatement statement) {
        if (statement == null) return false;
        if (statement instanceof IASTReturnStatement) return true;
        if (statement instanceof IASTCompoundStatement block) {
            IASTStatement[] statements = block.getStatements();
            return statements.length > 0 && endsWithReturn(statements[statements.length - 1]);
        }
        return false;
    }
}
