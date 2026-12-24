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
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "empty-else-branch".
 *
 * <p>Detects: an else branch with an empty body.</p>
 *
 * <p>An empty else branch documents an intention that was never carried
 * out, or it is the remains of a branch that was emptied. Either way the
 * branch says nothing and only makes the reader look for the difference.
 * The rule reports the if statement.</p>
 */
public final class EmptyElseBranchChecker extends AbstractStyleCheck {

    public EmptyElseBranchChecker() {
        super("empty-else-branch", "else branch with an empty body",
              REQUIRED, IASTIfStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTIfStatement stmt)) return;
        IASTStatement elseClause = stmt.getElseClause();
        if (elseClause == null) return;
        if (!isEmpty(elseClause)) return;
        flag(ctx, stmt, "else branch is empty");
    }

    /** True when the branch holds no statement at all. */
    private static boolean isEmpty(IASTStatement statement) {
        if (statement instanceof IASTNullStatement) return true;
        if (statement instanceof IASTCompoundStatement block) {
            IASTStatement[] statements = block.getStatements();
            if (statements.length == 0) return true;
            for (IASTStatement inner : statements) {
                if (!(inner instanceof IASTNullStatement)) return false;
            }
            return true;
        }
        return false;
    }
}
