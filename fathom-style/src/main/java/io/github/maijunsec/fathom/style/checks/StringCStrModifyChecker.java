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

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "string-c-str-modify".
 *
 * <p>Detects: a write through the pointer that {@code c_str()} returns -
 * {@code s.c_str()[0] = 'x'} or {@code *s.c_str() = 'x'}.</p>
 *
 * <p>{@code c_str()} returns a pointer to the characters of the string, and
 * the standard does not allow them to be modified through it, so the write
 * changes a buffer the string still owns.</p>
 *
 * <p>The predicate is the shape of the write: the call has to be the base of
 * a subscript or of a dereference that is the target of an assignment. A
 * read through the same pointer is left alone.</p>
 */
public final class StringCStrModifyChecker extends AbstractStyleCheck {

    public StringCStrModifyChecker() {
        super("string-c-str-modify", "std::string modified through c_str()",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!"c_str".equals(LibraryRuleSupport.memberName(call))) return;
        if (!isWriteTarget(call)) return;
        flag(ctx, call, "std::string modified through c_str(): the characters "
                + "of the string must not be written to");
    }

    /** True when the call is the base of a write. */
    private static boolean isWriteTarget(IASTFunctionCallExpression call) {
        IASTNode parent = call.getParent();
        if (parent instanceof IASTArraySubscriptExpression) {
            return isAssignmentTarget(parent);
        }
        if (parent instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_star) {
            return isAssignmentTarget(unary);
        }
        return false;
    }

    /** True when the node is the target of an assignment. */
    private static boolean isAssignmentTarget(IASTNode target) {
        IASTNode parent = target.getParent();
        if (!(parent instanceof IASTBinaryExpression binary)) return false;
        return binary.getOperator() == IASTBinaryExpression.op_assign
                && binary.getOperand1() == target;
    }
}
