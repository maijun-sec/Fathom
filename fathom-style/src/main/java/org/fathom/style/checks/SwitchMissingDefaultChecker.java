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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "switch-missing-default".
 *
 * <p>Detects: a switch statement without a default label.</p>
 *
 * <p>Without a default label the switch does nothing for the values it
 * does not list, and the reader has to check the whole list to find out
 * whether that is intended. The rule reports the switch statement.</p>
 */
public final class SwitchMissingDefaultChecker extends AbstractStyleCheck {

    public SwitchMissingDefaultChecker() {
        super("switch-missing-default", "switch statement without a default label",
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
        IASTStatement body = stmt.getBody();
        if (body instanceof IASTCompoundStatement block) {
            for (IASTStatement statement : block.getStatements()) {
                if (statement instanceof IASTDefaultStatement) return;
            }
            flag(ctx, stmt, "switch statement without a default label");
            return;
        }
        if (body == null) {
            flag(ctx, stmt, "switch statement without a default label");
            return;
        }
        for (IASTNode kid : body.getChildren()) {
            if (kid instanceof IASTDefaultStatement) return;
        }
        flag(ctx, stmt, "switch statement without a default label");
    }
}
