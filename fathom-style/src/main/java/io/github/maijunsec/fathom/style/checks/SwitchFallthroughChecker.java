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

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "switch-fallthrough".
 *
 * <p>Detects: a switch clause that falls through into the next
 * clause.</p>
 *
 * <p>A clause falls through when its last statement does not leave the
 * switch. The clause that ends the switch does not need a jump, and a
 * clause without any statement of its own only groups labels, so neither
 * is reported.</p>
 */
public final class SwitchFallthroughChecker extends AbstractStyleCheck {

    public SwitchFallthroughChecker() {
        super("switch-fallthrough", "switch clause that falls through",
              REQUIRED, IASTSwitchStatement.class, IASTCaseStatement.class);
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
        if (!(body instanceof IASTCompoundStatement block)) return;
        IASTStatement[] statements = block.getStatements();
        for (int i = 0; i < statements.length; i++) {
            if (!isLabel(statements[i])) continue;
            int end = clauseEnd(statements, i);
            if (end >= statements.length) {
                // The last clause of the switch: falling out of it is fine.
                i = end;
                continue;
            }
            if (i + 1 >= end) {
                // The clause holds no statement of its own, it only groups
                // the labels that follow it.
                i = end - 1;
                continue;
            }
            if (leavesSwitch(statements[end - 1])) continue;
            if (statements[i] instanceof IASTCaseStatement) {
                flag(ctx, statements[i], "switch clause falls through into the next clause");
            }
            i = end - 1;
        }
    }

    /** The index of the first statement of the next clause. */
    private static int clauseEnd(IASTStatement[] statements, int start) {
        int i = start + 1;
        while (i < statements.length && !isLabel(statements[i])) {
            i++;
        }
        return i;
    }

    /** True when the statement leaves the switch. */
    private static boolean leavesSwitch(IASTStatement statement) {
        if (statement instanceof IASTBreakStatement) return true;
        if (statement instanceof IASTContinueStatement) return true;
        if (statement instanceof IASTReturnStatement) return true;
        if (statement instanceof IASTGotoStatement) return true;
        if (statement instanceof IASTCompoundStatement block) {
            IASTStatement[] statements = block.getStatements();
            return statements.length > 0 && leavesSwitch(statements[statements.length - 1]);
        }
        return false;
    }

    private static boolean isLabel(IASTStatement statement) {
        return statement instanceof IASTCaseStatement
                || statement instanceof IASTDefaultStatement;
    }
}
