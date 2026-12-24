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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTContinueStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "omitted-break".
 *
 * <p>Detects: a switch clause that runs into the next one.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 9.4.2 - a switch clause has to
 * end the way it is meant to end.</p>
 *
 * <h2>What ends a clause</h2>
 * <p>A clause that is not the last one of the switch has to end with
 * {@code break}, {@code return}, {@code continue}, {@code goto} or a
 * {@code throw}. A clause with an empty body is a deliberate fall-through
 * and is not reported.</p>
 *
 * <p>The clauses of a switch are the label statements of its body and the
 * statements that follow them, so the analysis runs once per switch: that
 * way a {@code default} label in the middle of the switch is covered as
 * well.</p>
 */
public final class OmittedBreakChecker extends AbstractStyleCheck {

    public OmittedBreakChecker() {
        super("omitted-break", "switch clause that does not end with a break",
              REQUIRED, IASTSwitchStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSwitchStatement statement)) return;
        IASTStatement body = statement.getBody();
        if (!(body instanceof IASTCompoundStatement compound)) return;
        List<Clause> clauses = clauses(compound);
        for (int i = 0; i < clauses.size() - 1; i++) {
            Clause clause = clauses.get(i);
            if (clause.body.isEmpty()) continue;
            if (endsWithExit(clause.body.get(clause.body.size() - 1))) continue;
            flag(ctx, clause.label, "switch clause without a break: "
                    + clause.label.getRawSignature());
        }
    }

    /** A label of the switch and the statements that belong to it. */
    private static final class Clause {
        private final IASTNode label;
        private final List<IASTStatement> body = new ArrayList<>();

        Clause(IASTNode label) { this.label = label; }
    }

    /** Split the body of the switch into its clauses. */
    private static List<Clause> clauses(IASTCompoundStatement body) {
        List<Clause> clauses = new ArrayList<>();
        Clause current = null;
        for (IASTNode child : body.getChildren()) {
            if (child == null) continue;
            if (child instanceof IASTCaseStatement || child instanceof IASTDefaultStatement) {
                current = new Clause(child);
                clauses.add(current);
                continue;
            }
            if (current == null) continue;
            if (child instanceof IASTStatement statement) {
                current.body.add(statement);
            }
        }
        return clauses;
    }

    /** True when the statement leaves the switch. */
    private static boolean endsWithExit(IASTStatement statement) {
        IASTStatement last = lastStatement(statement);
        if (last == null) return false;
        if (last instanceof IASTBreakStatement) return true;
        if (last instanceof IASTReturnStatement) return true;
        if (last instanceof IASTContinueStatement) return true;
        if (last instanceof IASTGotoStatement) return true;
        return isThrowStatement(last);
    }

    /** The statement the clause really ends with. */
    private static IASTStatement lastStatement(IASTStatement statement) {
        IASTStatement current = statement;
        while (current instanceof IASTCompoundStatement compound) {
            IASTNode[] children = compound.getChildren();
            IASTStatement last = null;
            for (IASTNode child : children) {
                if (child instanceof IASTStatement childStatement) {
                    last = childStatement;
                }
            }
            if (last == null) return null;
            current = last;
        }
        return current;
    }

    /** True when the statement is a throw. */
    private static boolean isThrowStatement(IASTStatement statement) {
        if (!(statement instanceof IASTExpressionStatement expressionStatement)) {
            return false;
        }
        IASTExpression expression = expressionStatement.getExpression();
        if (!(expression instanceof IASTUnaryExpression unary)) return false;
        return unary.getOperator() == IASTUnaryExpression.op_throw;
    }
}
