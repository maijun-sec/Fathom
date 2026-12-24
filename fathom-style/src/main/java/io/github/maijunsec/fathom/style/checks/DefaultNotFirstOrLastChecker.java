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
 * Content-derived rule id: "default-not-first-or-last".
 *
 * <p>Detects: a default label that is neither the first nor the last
 * clause of a switch.</p>
 *
 * <p>A default label in the middle of the switch hides the clauses that
 * come after it: the reader has to check every label to learn what the
 * default really covers. The rule leaves a default that is the first or
 * the last clause alone, and a switch with a single clause alone.</p>
 */
public final class DefaultNotFirstOrLastChecker extends AbstractStyleCheck {

    public DefaultNotFirstOrLastChecker() {
        super("default-not-first-or-last", "default label that is neither first nor last",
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
        if (!(stmt.getBody() instanceof IASTCompoundStatement block)) return;
        IASTStatement[] statements = block.getStatements();
        int clauses = 0;
        int defaultPosition = -1;
        for (IASTStatement statement : statements) {
            if (statement instanceof IASTCaseStatement || statement instanceof IASTDefaultStatement) {
                clauses++;
                if (defaultPosition < 0 && statement instanceof IASTDefaultStatement) {
                    defaultPosition = clauses;
                }
            }
        }
        if (defaultPosition < 0) return;
        if (clauses <= 1) return;
        if (defaultPosition == 1 || defaultPosition == clauses) return;
        flag(ctx, stmt, "default label is neither the first nor the last clause");
    }
}
