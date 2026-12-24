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
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "errno-direct-access".
 *
 * <p>Detects: a direct read or write of {@code errno} - an identifier
 * expression that names {@code errno}. The address of {@code errno} handed
 * to a function is not a direct access and is left alone.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 22.4.1 (Required): the error value has
 * to be read immediately after the call that set it, and the only write the
 * standard sanctions is the assignment of zero that clears it before a new
 * operation. The assignment of zero is therefore the one direct write the
 * rule accepts; every other direct access is reported.</p>
 *
 * <p>The finding is reported on the identifier expression itself.</p>
 */
public final class ErrnoDirectAccessChecker extends AbstractStyleCheck {

    public ErrnoDirectAccessChecker() {
        super("errno-direct-access", "direct access to errno",
              REQUIRED, IASTIdExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTIdExpression id)) return;
        if (!"errno".equals(LibraryRuleSupport.simpleName(
                LibraryRuleSupport.rawName(id.getName())))) return;

        IASTNode parent = id.getParent();
        // "&errno" hands the address to a function; that is not a direct access.
        if (parent instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_amper) {
            return;
        }
        // "errno = 0" is the sanctioned way to clear the error value.
        if (isClearingAssignment(id, parent)) return;

        flag(ctx, id, "direct access to errno: the error value has to be read "
                + "right after the call that set it");
    }

    /** True when the identifier is the left side of an assignment of zero. */
    private static boolean isClearingAssignment(IASTIdExpression id, IASTNode parent) {
        if (!(parent instanceof IASTBinaryExpression binary)) return false;
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return false;
        if (binary.getOperand1() != id) return false;
        IASTExpression value = binary.getOperand2();
        return value instanceof IASTLiteralExpression literal
                && literal.getKind() == IASTLiteralExpression.lk_integer_constant
                && "0".equals(literal.getRawSignature().trim());
    }
}
