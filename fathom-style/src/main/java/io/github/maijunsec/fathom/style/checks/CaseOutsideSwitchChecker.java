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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "case-outside-switch".
 *
 * <p>Detects: a case label that does not belong to a switch statement.</p>
 *
 * <p>A case label outside a switch is a syntax error, so the code around
 * it does not mean what it looks like it means: the label is usually a
 * switch statement that was closed too early.</p>
 */
public final class CaseOutsideSwitchChecker extends AbstractStyleCheck {

    public CaseOutsideSwitchChecker() {
        super("case-outside-switch", "case label outside a switch statement",
              REQUIRED, IASTCaseStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCaseStatement statement)) return;
        if (enclosingSwitch(statement) != null) return;
        flag(ctx, statement, "case label outside a switch statement");
    }

    /** The switch statement a node belongs to, or {@code null}. */
    private static IASTSwitchStatement enclosingSwitch(IASTNode node) {
        for (IASTNode current = node.getParent(); current != null; current = current.getParent()) {
            if (current instanceof IASTSwitchStatement statement) return statement;
        }
        return null;
    }
}
