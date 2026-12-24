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

import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "switch-single-clause".
 *
 * <p>Detects: a switch statement with a single clause.</p>
 *
 * <p>A switch with one clause decides between two values, which an if
 * statement says in a way that needs no jump table and no default
 * label. The rule reports the switch statement.</p>
 */
public final class SwitchSingleClauseChecker extends AbstractStyleCheck {

    public SwitchSingleClauseChecker() {
        super("switch-single-clause", "switch statement with a single clause",
              REQUIRED, IASTSwitchStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSwitchStatement stmt)) return;
        if (countClauses(stmt.getBody()) != 1) return;
        flag(ctx, stmt, "switch statement with a single clause");
    }

    /** The number of case and default labels in the switch body. */
    private static int countClauses(IASTStatement body) {
        if (body == null) return 0;
        int count = 0;
        if (body instanceof IASTCompoundStatement block) {
            for (IASTStatement statement : block.getStatements()) {
                if (isLabel(statement)) count++;
            }
            return count;
        }
        for (IASTNode kid : body.getChildren()) {
            if (kid instanceof IASTCaseStatement || kid instanceof IASTDefaultStatement) {
                count++;
            }
        }
        return count;
    }

    private static boolean isLabel(IASTStatement statement) {
        return statement instanceof IASTCaseStatement
                || statement instanceof IASTDefaultStatement;
    }
}
