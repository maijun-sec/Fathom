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
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unreachable-statement".
 *
 * <p>Detects: a statement that can never be reached.</p>
 *
 * <p>A statement that directly follows a return, a break, a continue or
 * a goto in the same block is unreachable: the exit has already left the
 * block. The rule reports the unreachable statement itself. A label or a
 * case label behind the exit is a jump target and stays reachable.</p>
 */
public final class UnreachableStatementChecker extends AbstractStyleCheck {

    public UnreachableStatementChecker() {
        super("unreachable-statement", "statement that can never be reached",
              REQUIRED, IASTStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTStatement statement)) return;
        if (isJumpTarget(statement)) return;
        IASTNode parent = statement.getParent();
        if (!(parent instanceof IASTCompoundStatement block)) return;
        IASTStatement[] statements = block.getStatements();
        int index = indexOf(statements, statement);
        if (index <= 0) return;
        if (!isExit(statements[index - 1])) return;
        flag(ctx, statement, "statement can never be reached");
    }

    /** The index of the node in the array, or -1. */
    private static int indexOf(IASTStatement[] statements, IASTStatement statement) {
        for (int i = 0; i < statements.length; i++) {
            if (statements[i] == statement) return i;
        }
        return -1;
    }

    /** True when the statement leaves the block unconditionally. */
    private static boolean isExit(IASTStatement statement) {
        return statement instanceof IASTReturnStatement
                || statement instanceof IASTBreakStatement
                || statement instanceof IASTContinueStatement
                || statement instanceof IASTGotoStatement;
    }

    /** A label or a case label is a jump target and stays reachable. */
    private static boolean isJumpTarget(IASTStatement statement) {
        return statement instanceof IASTLabelStatement
                || statement instanceof IASTCaseStatement
                || statement instanceof IASTDefaultStatement;
    }
}
