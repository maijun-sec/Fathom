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
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "case-in-nested-block".
 *
 * <p>Detects: a case label whose enclosing block is not the body of the
 * switch.</p>
 *
 * <p>A label that sits in a nested block of the switch body belongs to
 * that block: the jump into the middle of it skips the statements that
 * come before, which the reader does not expect from a label. The rule
 * reports a label that is not a direct clause of its switch.</p>
 */
public final class CaseInNestedBlockChecker extends AbstractStyleCheck {

    public CaseInNestedBlockChecker() {
        super("case-in-nested-block", "case label outside the switch body",
              REQUIRED, IASTCaseStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCaseStatement label)) return;
        IASTSwitchStatement owner = enclosingSwitch(label);
        if (owner == null) return;
        IASTStatement body = owner.getBody();
        if (body == null) return;
        if (label.getParent() == body) return;
        flag(ctx, label, "case label is not a direct clause of the switch body");
    }

    /** The switch the label belongs to, or null. */
    private static IASTSwitchStatement enclosingSwitch(IASTNode node) {
        for (IASTNode parent = node.getParent(); parent != null; parent = parent.getParent()) {
            if (parent instanceof IASTSwitchStatement stmt) return stmt;
        }
        return null;
    }
}
