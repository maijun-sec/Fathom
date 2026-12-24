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
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dead-code-after-break".
 *
 * <p>Detects: a statement that follows a break statement in the same
 * block.</p>
 *
 * <p>The break leaves the loop or the switch, so the statement behind it
 * can never run. A case label behind the break is the next clause of the
 * switch and stays reachable; the rule reports the block that holds the
 * dead statement, once per block.</p>
 */
public final class DeadCodeAfterBreakChecker extends AbstractStyleCheck {

    public DeadCodeAfterBreakChecker() {
        super("dead-code-after-break", "statement after a break",
              REQUIRED, IASTCompoundStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompoundStatement block)) return;
        IASTStatement[] statements = block.getStatements();
        for (int i = 0; i + 1 < statements.length; i++) {
            if (!(statements[i] instanceof IASTBreakStatement)) continue;
            IASTStatement next = statements[i + 1];
            if (isJumpTarget(next)) continue;
            flag(ctx, block, "statement after a break can never be reached");
            return;
        }
    }

    /** A label or a case label is a jump target and stays reachable. */
    private static boolean isJumpTarget(IASTStatement statement) {
        return statement instanceof IASTLabelStatement
                || statement instanceof IASTCaseStatement
                || statement instanceof IASTDefaultStatement;
    }
}
