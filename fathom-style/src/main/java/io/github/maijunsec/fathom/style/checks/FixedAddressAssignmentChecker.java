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
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "fixed-address-assignment".
 *
 * <p>Detects: a pointer initialised with a fixed address.</p>
 *
 * <p>An address written into the source is an address that is valid on
 * the machine where the program was written and nowhere else. It also
 * says where the program expects to find a device, a register or a
 * mapping, which is the kind of information an attacker reads out of a
 * binary.</p>
 *
 * <p>The predicate: a pointer - a declarator that carries a pointer
 * operator, or a declared type name that ends with a star - that is given
 * a hexadecimal integer literal, either directly or through a cast.</p>
 */
public final class FixedAddressAssignmentChecker extends AbstractStyleCheck {

    public FixedAddressAssignmentChecker() {
        super("fixed-address-assignment", "pointer assigned a fixed address",
              REQUIRED, IASTEqualsInitializer.class, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer initializer) {
            IASTInitializerClause clause = initializer.getInitializerClause();
            IASTExpression value = expressionOf(clause);
            if (value == null) return;
            IASTNode parent = initializer.getParent();
            if (!(parent instanceof IASTDeclarator declarator)) return;
            if (!isPointer(declarator)) return;
            if (!holdsFixedAddress(value)) return;
            flag(ctx, initializer, "pointer assigned a fixed address: "
                    + StyleContext.textOf(value));
            return;
        }
        if (node instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
            IASTExpression left = binary.getOperand1();
            if (!(left instanceof IASTIdExpression id)) return;
            IASTName name = id.getName();
            if (name == null) return;
            if (!holdsFixedAddress(binary.getOperand2())) return;
            flag(ctx, binary, "pointer assigned a fixed address: "
                    + StyleContext.textOf(binary.getOperand2()));
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the declarator declares a pointer. */
    private static boolean isPointer(IASTDeclarator declarator) {
        if (declarator.getPointerOperators() != null
                && declarator.getPointerOperators().length > 0) {
            return true;
        }
        IASTNode parent = declarator.getParent();
        if (parent instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration declaration) {
            String type = declaration.getDeclSpecifier() == null
                    ? null : declaration.getDeclSpecifier().getRawSignature();
            return type != null && type.trim().endsWith("*");
        }
        return false;
    }

    /** Whether the expression is, or casts, a hexadecimal literal. */
    private static boolean holdsFixedAddress(IASTExpression expression) {
        if (expression instanceof IASTCastExpression cast) {
            IASTExpression operand = cast.getOperand();
            return operand != null && isHexLiteral(operand);
        }
        return isHexLiteral(expression);
    }

    /** Whether the expression is a hexadecimal integer literal. */
    private static boolean isHexLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        String raw = literal.getRawSignature();
        if (raw == null) return false;
        String digits = raw.trim();
        if (digits.length() > 2 && digits.charAt(0) == '0'
                && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
            return true;
        }
        return false;
    }

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause == null) return null;
        if (clause instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }
}
