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

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-to-pointer-cast".
 *
 * <p>Detects: a cast between an array and a pointer.</p>
 *
 * <p>An array does not convert to a pointer implicitly in C++, so such a
 * cast is always explicit. The interesting direction is the array to pointer
 * one: the size information of the array is dropped and only the address of
 * the first element survives. The reverse direction is reported as well.</p>
 *
 * <p>The type a cast names is read from the declarator the cast carries,
 * because the resolved type of the expression loses the array: the type of
 * the expression that holds the cast is the pointer the array decays to.
 * The declarator still says that the target was written as an array, and
 * an array declarator is what tells that apart from a pointer to an
 * array.</p>
 */
public final class ArrayToPointerCastChecker extends AbstractStyleCheck {

    public ArrayToPointerCastChecker() {
        super("array-to-pointer-cast", "cast between an array and a pointer",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        IType from = operandType(cast);
        IType to = targetType(cast);
        if (from == null || to == null) return;
        boolean arrayToPointer = isArray(from) && isPointer(to);
        boolean pointerToArray = isPointer(from) && targetsAnArray(cast, to);
        if (!arrayToPointer && !pointerToArray) return;
        flag(ctx, cast, "cast between an array and a pointer");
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
     * Whether the cast names an array as its target type.
     *
     * <p>Every declarator of the chain has to be an array declarator: an
     * array of an array is an array, an array behind a pointer is not.</p>
     */
    private static boolean targetsAnArray(IASTCastExpression cast, IType resolved) {
        if (isArray(resolved)) return true;
        IASTTypeId typeId = cast.getTypeId();
        if (typeId == null) return false;
        IASTDeclarator declarator = typeId.getAbstractDeclarator();
        if (declarator == null) return false;
        for (int i = 0; i < 8 && declarator != null; i++) {
            if (!(declarator instanceof IASTArrayDeclarator)) return false;
            declarator = declarator.getNestedDeclarator();
        }
        return declarator == null;
    }

    private static boolean isArray(IType type) {
        return resolve(type) instanceof IArrayType;
    }

    private static boolean isPointer(IType type) {
        return resolve(type) instanceof IPointerType;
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
