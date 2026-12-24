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
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "missing-default-case".
 *
 * <p>Detects: a switch statement without a {@code default} label.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 9.4.2 - a switch has to have a
 * default label, so that a value the author did not think of does not run
 * past the end of the switch silently. It also covers MISRA C:2012 rule
 * 16.4, which asks for the same thing.</p>
 *
 * <p>This rule used to have a twin, {@code switch-missing-default}, that
 * judged the same defect under a second id. The two were merged into this
 * one: the defect is reported once, under the id that carries the Juliet
 * CWE-478 family mapping.</p>
 */
public final class MissingDefaultCaseChecker extends AbstractStyleCheck {

    public MissingDefaultCaseChecker() {
        super("missing-default-case", "switch statement without a default label",
              REQUIRED, IASTSwitchStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSwitchStatement statement)) return;
        IASTStatement body = statement.getBody();
        if (body == null) {
            // A switch with no body at all has no default label either.
            flag(ctx, statement, "switch statement without a default label");
            return;
        }
        if (hasDefault(body)) return;
        flag(ctx, statement, "switch statement without a default label");
    }

    /** True when the body of the switch holds a default label. */
    private static boolean hasDefault(IASTStatement body) {
        if (body instanceof IASTCompoundStatement compound) {
            for (IASTStatement statement : compound.getStatements()) {
                if (statement instanceof IASTDefaultStatement) return true;
            }
            return false;
        }
        for (IASTNode child : body.getChildren()) {
            if (child instanceof IASTDefaultStatement) return true;
        }
        return false;
    }
}
