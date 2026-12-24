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

import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IQualifierType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCastExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "const-cast-removal".
 *
 * <p>Detects: a const_cast that removes a const qualifier.</p>
 *
 * <p>The cast must be a {@code const_cast} and the operand must be
 * const-qualified while the target type is not: that is the case where the
 * cast actually takes away a guarantee the type system gave the program. A
 * {@code const_cast} that only adds a qualifier is not reported here.</p>
 *
 * <p>The qualifier is read from the type itself: a qualified type says
 * whether it is const, and a pointer says so for the value it points at as
 * well as for the pointer itself. A type whose name happens to hold the
 * letters of a qualifier - a class named {@code constant}, say - carries no
 * qualifier and is not reported.</p>
 */
public final class ConstCastRemovalChecker extends AbstractStyleCheck {

    public ConstCastRemovalChecker() {
        super("const-cast-removal", "const_cast removes a const qualifier",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        if (cast.getOperator() != ICPPASTCastExpression.op_const_cast) {
            return;
        }
        IType from = operandType(cast);
        IType to = targetType(cast);
        if (from == null || to == null) return;
        if (!isConstQualified(from)) return;
        if (isConstQualified(to)) return;
        flag(ctx, cast, "const_cast removes a const qualifier");
    }

    private static IType operandType(IASTCastExpression cast) {
        IASTExpression operand = cast.getOperand();
        if (operand == null) return null;
        try {
            return operand.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * Whether the type carries a const qualifier.
     *
     * <p>A pointer carries the qualifier of the value it points at as well
     * as the qualifier of the pointer itself: casting away the const of a
     * {@code const char *} takes away the guarantee just as much as casting
     * away the const of a {@code const int}.</p>
     */
    private static boolean isConstQualified(IType type) {
        IType resolved = resolve(type);
        if (resolved instanceof IQualifierType qualifier) {
            return qualifier.isConst();
        }
        if (resolved instanceof IPointerType pointer) {
            if (pointer.isConst()) return true;
            return isConstQualified(pointer.getType());
        }
        return false;
    }

    /** Strip typedefs so the underlying type can be classified. */
    private static IType resolve(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return current;
            current = next;
        }
        return current;
    }
}
