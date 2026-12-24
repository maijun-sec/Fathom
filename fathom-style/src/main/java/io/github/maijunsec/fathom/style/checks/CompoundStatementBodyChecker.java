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
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "compound-statement-body".
 *
 * <p>Detects: a loop or a selection statement whose body is not a
 * compound statement.</p>
 *
 * <p>A single statement as the body of a loop hides where the body
 * starts and where it ends: the statements that follow the body are
 * outside it, but only the indentation says so. The rule reports the
 * statement whose body is not a block, once per statement.</p>
 */
public final class CompoundStatementBodyChecker extends AbstractStyleCheck {

    public CompoundStatementBodyChecker() {
        super("compound-statement-body", "body is not a compound statement",
              REQUIRED, IASTForStatement.class, IASTWhileStatement.class,
              IASTDoStatement.class, IASTIfStatement.class, IASTSwitchStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTIfStatement stmt) {
            checkIf(stmt, ctx);
            return;
        }
        IASTStatement body = bodyOf(node);
        if (body == null) return;
        if (body instanceof IASTCompoundStatement) return;
        flag(ctx, node, "body is not a compound statement");
    }

    /** The body of a loop or of a switch. */
    private static IASTStatement bodyOf(IASTNode node) {
        if (node instanceof IASTForStatement stmt) return stmt.getBody();
        if (node instanceof IASTWhileStatement stmt) return stmt.getBody();
        if (node instanceof IASTDoStatement stmt) return stmt.getBody();
        if (node instanceof IASTSwitchStatement stmt) return stmt.getBody();
        return null;
    }

    /** An if statement has two bodies: the then branch and the else branch. */
    private void checkIf(IASTIfStatement stmt, StyleContext ctx) {
        IASTStatement thenClause = stmt.getThenClause();
        if (thenClause != null && !(thenClause instanceof IASTCompoundStatement)) {
            flag(ctx, stmt, "body is not a compound statement");
            return;
        }
        IASTStatement elseClause = stmt.getElseClause();
        if (elseClause == null) return;
        if (elseClause instanceof IASTCompoundStatement) return;
        if (elseClause instanceof IASTIfStatement) return;
        flag(ctx, stmt, "else branch is not a compound statement");
    }
}
