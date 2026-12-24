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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPPointerToMemberType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pmf-comparison-non-nullptr".
 *
 * <p>Detects: a pointer-to-member compared with something other than
 * nullptr.</p>
 *
 * <p>A pointer to member only has one valid comparison operand,
 * {@code nullptr}. Comparing it with a null pointer constant of another
 * type - the integer literal zero in particular - is not a comparison the
 * language defines, and the code that writes it usually means something
 * else entirely.</p>
 */
public final class PmfComparisonNonNullptrChecker extends AbstractStyleCheck {

    public PmfComparisonNonNullptrChecker() {
        super("pmf-comparison-non-nullptr", "pointer-to-member compared with something other than nullptr",
                REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (!isComparison(binary.getOperator())) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        boolean leftIsMember = isPointerToMember(typeOf(left));
        boolean rightIsMember = isPointerToMember(typeOf(right));
        if (!leftIsMember && !rightIsMember) return;
        IASTExpression other = leftIsMember ? right : left;
        if (isNullPointerLiteral(other)) return;
        flag(ctx, binary, "pointer-to-member compared with something other than nullptr");
    }

    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals
                || operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterEqual;
    }

    private static boolean isPointerToMember(IType type) {
        return type instanceof ICPPPointerToMemberType;
    }

    private static boolean isNullPointerLiteral(IASTExpression expr) {
        if (!(expr instanceof org.eclipse.cdt.core.dom.ast.IASTLiteralExpression literal)) {
            return false;
        }
        return literal.getKind() == org.eclipse.cdt.core.dom.ast.IASTLiteralExpression.lk_nullptr;
    }

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
