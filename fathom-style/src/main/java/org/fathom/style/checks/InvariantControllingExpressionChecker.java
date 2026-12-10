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

import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "invariant-controlling-expression".
 *
 * <p>Detects: a controlling expression that does not depend on the
 * loop.</p>
 *
 * <p>The condition of a loop has to change while the loop runs, or the
 * loop never ends. The rule checks the condition against the loop: for a
 * for statement the condition has to mention the variable the head
 * declares, for a while or a do statement the body has to write one of
 * the variables the condition reads. A body that calls a function is left
 * alone, because the call may change the condition behind the rule's
 * back.</p>
 */
public final class InvariantControllingExpressionChecker extends AbstractStyleCheck {

    public InvariantControllingExpressionChecker() {
        super("invariant-controlling-expression", "controlling expression that does not depend on the loop",
              REQUIRED, IASTForStatement.class, IASTWhileStatement.class, IASTDoStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTForStatement stmt) {
            checkFor(stmt, ctx);
            return;
        }
        if (node instanceof IASTWhileStatement stmt) {
            checkWhile(stmt.getCondition(), stmt.getBody(), stmt, ctx);
            return;
        }
        if (node instanceof IASTDoStatement stmt) {
            checkWhile(stmt.getCondition(), stmt.getBody(), stmt, ctx);
        }
    }

    /** A for statement: the condition has to mention the declared counter. */
    private void checkFor(IASTForStatement stmt, StyleContext ctx) {
        IASTExpression condition = stmt.getConditionExpression();
        if (condition == null) return;
        String counter = declaredCounter(stmt);
        if (counter == null) return;
        if (identifiersOf(condition).contains(counter)) return;
        flag(ctx, stmt, "controlling expression does not depend on the loop counter");
    }

    /** A while or a do statement: the body has to change the condition. */
    private void checkWhile(IASTExpression condition,
                            IASTStatement body,
                            IASTNode loop,
                            StyleContext ctx) {
        if (condition == null) return;
        Set<String> read = identifiersOf(condition);
        if (read.isEmpty()) {
            flag(ctx, loop, "controlling expression does not depend on the loop");
            return;
        }
        if (body == null) return;
        if (containsCall(body)) return;
        Set<String> written = writtenIdentifiers(body);
        for (String identifier : read) {
            if (written.contains(identifier)) return;
        }
        flag(ctx, loop, "controlling expression does not depend on the loop");
    }

    /** The variable the init clause of the for statement declares. */
    private static String declaredCounter(IASTForStatement stmt) {
        IASTStatement init = stmt.getInitializerStatement();
        if (init == null) return null;
        for (IASTNode kid : init.getChildren()) {
            for (IASTNode deeper : kid.getChildren()) {
                IASTName name = nameOf(deeper);
                if (name != null) return identifierOf(name);
            }
        }
        return null;
    }

    /** The identifiers the expression reads. */
    private static Set<String> identifiersOf(IASTExpression expression) {
        Set<String> out = new LinkedHashSet<>();
        collectIdentifiers(expression, out);
        return out;
    }

    private static void collectIdentifiers(IASTNode node, Set<String> out) {
        if (node == null) return;
        if (node instanceof IASTName name) {
            out.add(identifierOf(name));
            return;
        }
        for (IASTNode kid : node.getChildren()) {
            collectIdentifiers(kid, out);
        }
    }

    /** The identifiers the statement writes. */
    private static Set<String> writtenIdentifiers(IASTNode node) {
        Set<String> out = new LinkedHashSet<>();
        collectWritten(node, out);
        return out;
    }

    private static void collectWritten(IASTNode node, Set<String> out) {
        if (node == null) return;
        if (node instanceof IASTBinaryExpression bin && isAssignment(bin.getOperator())) {
            IASTName name = nameOf(bin.getOperand1());
            if (name != null) out.add(identifierOf(name));
        }
        if (node instanceof IASTUnaryExpression unary && isIncrement(unary.getOperator())) {
            IASTName name = nameOf(unary.getOperand());
            if (name != null) out.add(identifierOf(name));
        }
        for (IASTNode kid : node.getChildren()) {
            collectWritten(kid, out);
        }
    }

    /** True when the statement calls a function. */
    private static boolean containsCall(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTFunctionCallExpression) return true;
        for (IASTNode kid : node.getChildren()) {
            if (containsCall(kid)) return true;
        }
        return false;
    }

    /** The name of the expression, when it is a plain identifier. */
    private static IASTName nameOf(IASTNode node) {
        if (node instanceof IASTName name) return name;
        if (node == null) return null;
        for (IASTNode kid : node.getChildren()) {
            if (kid instanceof IASTName name) return name;
        }
        return null;
    }

    private static boolean isAssignment(int operator) {
        return operator == IASTBinaryExpression.op_assign
                || operator == IASTBinaryExpression.op_plusAssign
                || operator == IASTBinaryExpression.op_minusAssign
                || operator == IASTBinaryExpression.op_multiplyAssign
                || operator == IASTBinaryExpression.op_divideAssign
                || operator == IASTBinaryExpression.op_moduloAssign
                || operator == IASTBinaryExpression.op_shiftLeftAssign
                || operator == IASTBinaryExpression.op_shiftRightAssign
                || operator == IASTBinaryExpression.op_binaryAndAssign
                || operator == IASTBinaryExpression.op_binaryXorAssign
                || operator == IASTBinaryExpression.op_binaryOrAssign;
    }

    private static boolean isIncrement(int operator) {
        return operator == IASTUnaryExpression.op_prefixIncr
                || operator == IASTUnaryExpression.op_postFixIncr
                || operator == IASTUnaryExpression.op_prefixDecr
                || operator == IASTUnaryExpression.op_postFixDecr;
    }

    /** The identifier of a name. */
    private static String identifierOf(IASTName name) {
        char[] id = name.getSimpleID();
        if (id != null && id.length > 0) return new String(id);
        String text = name.toString();
        return text == null ? "" : text;
    }
}
