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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "self-assignment".
 *
 * <p>Detects: an assignment whose left-hand side and right-hand side are
 * the same expression.</p>
 *
 * <p>The rule covers MISRA C++:2023 directive 15.8.1 - a copy or move
 * assignment has to handle the case that the object is assigned to
 * itself.</p>
 *
 * <p>Only a plain assignment to a variable or to a member is reported: an
 * assignment through a pointer ({@code *p = *p;}) moves a value rather than
 * aliasing the same object, so it is left alone.</p>
 */
public final class SelfAssignmentChecker extends AbstractStyleCheck {

    public SelfAssignmentChecker() {
        super("self-assignment", "variable assigned to itself",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (left == null || right == null) return;
        if (!isSimpleTarget(left)) return;
        String leftText = text(left);
        String rightText = text(right);
        if (leftText.isEmpty() || !leftText.equals(rightText)) return;
        flag(ctx, binary, "self-assignment: " + leftText + " = " + rightText);
    }

    /** True for a variable or a member - the targets a self-assignment hits. */
    private static boolean isSimpleTarget(IASTExpression expression) {
        return expression instanceof IASTIdExpression
                || expression instanceof IASTFieldReference;
    }

    /** The text of an expression, with the whitespace collapsed. */
    private static String text(IASTExpression expression) {
        String raw = expression.getRawSignature();
        if (raw == null) return "";
        return raw.replaceAll("\\s+", " ").trim();
    }
}
