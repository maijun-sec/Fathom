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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IASTTypeIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "sizeof-pointer-type".
 *
 * <p>Detects: {@code sizeof} applied to a pointer instead of to the object
 * it points to.</p>
 *
 * <p>{@code sizeof(p)} on a pointer yields the size of the pointer, not the
 * size of the object it points to, so the result is almost never what the
 * author meant. {@code sizeof(*p)} is the form that gives the size of the
 * object.</p>
 *
 * <p>Only a pointer whose type the parser can resolve is reported, so that
 * the rule stays quiet when the type is not known.</p>
 */
public final class SizeofPointerTypeChecker extends AbstractStyleCheck {

    public SizeofPointerTypeChecker() {
        super("sizeof-pointer-type", "sizeof applied to a pointer",
              REQUIRED, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression unary)) return;
        if (unary.getOperator() != IASTUnaryExpression.op_sizeof) return;
        IASTExpression operand = unwrap(unary.getOperand());
        if (operand == null) return;
        if (operand instanceof IASTTypeIdExpression typeId) {
            IASTTypeId id = typeId.getTypeId();
            if (id == null) return;
            if (pointerDepth(id.getAbstractDeclarator()) > 0) {
                flag(ctx, node, "sizeof applied to a pointer type");
            }
            return;
        }
        if (operand instanceof IASTIdExpression id) {
            IBinding binding = id.getName().getBinding();
            if (!(binding instanceof IVariable variable)) return;
            IType type = variable.getType();
            if (type instanceof IPointerType) {
                flag(ctx, node, "sizeof applied to a pointer");
            }
        }
    }

    /** Removes the brackets the parser puts around an operand. */
    private static IASTExpression unwrap(IASTExpression expression) {
        IASTExpression current = expression;
        while (current instanceof IASTUnaryExpression unary
                && unary.getOperator() == IASTUnaryExpression.op_bracketedPrimary) {
            current = unary.getOperand();
        }
        return current;
    }

    /** The number of pointer operators in a declarator chain. */
    private static int pointerDepth(IASTDeclarator declarator) {
        int depth = 0;
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            depth += current.getPointerOperators().length;
        }
        return depth;
    }
}
