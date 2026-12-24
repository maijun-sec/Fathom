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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "free-pointer-not-at-start".
 *
 * <p>Detects: a pointer released at an offset into the buffer it
 * points at.</p>
 *
 * <p>{@code free(p + n)} and {@code delete (p + n)} do not release the
 * block that was allocated. They hand the allocator an address in the
 * middle of the block, which the allocator cannot match with the block
 * it keeps - so the block is never released and the allocator's own
 * bookkeeping is corrupted.</p>
 *
 * <p>The predicate: the argument of {@code free}, or the operand of a
 * {@code delete}, is a pointer arithmetic expression - a {@code +} or a
 * {@code -}. The parentheses the source puts around the expression do
 * not change the shape, so they are looked through.</p>
 */
public final class FreePointerNotAtStartChecker extends AbstractStyleCheck {

    public FreePointerNotAtStartChecker() {
        super("free-pointer-not-at-start", "pointer released at an offset into the buffer",
              REQUIRED, IASTFunctionCallExpression.class, ICPPASTDeleteExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            if (!"free".equals(calleeName(call))) return;
            List<IASTExpression> arguments = argumentsOf(call);
            if (arguments.isEmpty()) return;
            if (!isOffsetExpression(arguments.get(0))) return;
            flag(ctx, call, "pointer released at an offset into the buffer: free");
            return;
        }
        if (node instanceof ICPPASTDeleteExpression deleteExpression) {
            IASTExpression operand = deleteExpression.getOperand();
            if (operand == null) return;
            if (!isOffsetExpression(operand)) return;
            flag(ctx, deleteExpression,
                    "pointer released at an offset into the buffer: delete");
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the expression is a pointer arithmetic expression. */
    private static boolean isOffsetExpression(IASTExpression expression) {
        IASTExpression current = expression;
        while (current instanceof IASTUnaryExpression unary) {
            if (unary.getOperator() != IASTUnaryExpression.op_bracketedPrimary) return false;
            IASTExpression operand = unary.getOperand();
            if (operand == null) return false;
            current = operand;
        }
        if (!(current instanceof IASTBinaryExpression binary)) return false;
        return binary.getOperator() == IASTBinaryExpression.op_plus
                || binary.getOperator() == IASTBinaryExpression.op_minus;
    }

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /** The expressions a call passes, in order. */
    private static List<IASTExpression> argumentsOf(IASTFunctionCallExpression call) {
        List<IASTExpression> out = new ArrayList<>();
        IASTInitializerClause[] clauses = call.getArguments();
        if (clauses == null) return out;
        for (IASTInitializerClause clause : clauses) {
            if (clause == null) continue;
            IASTExpression expression = expressionOf(clause);
            if (expression != null) out.add(expression);
        }
        return out;
    }

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }
}
