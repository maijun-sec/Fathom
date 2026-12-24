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
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "function-pointer-cast".
 *
 * <p>Detects: a cast between a pointer to function and another type.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.2.4 (Required): a cast shall not be
 * performed between a pointer to function and any other type. A function
 * pointer and an object pointer are not interchangeable - one of them can
 * be called and the other one addresses data - so a cast between the two
 * hides the difference and lets the code go on treating a value as
 * callable after it has lost the type that made it callable.</p>
 *
 * <p>The criterion is that <em>exactly one</em> of the two sides of the
 * cast is a pointer to function:</p>
 * <ul>
 *   <li>both sides are pointers to function: the cast does not cross the
 *       boundary the clause draws, so the rule stays silent;</li>
 *   <li>neither side is a pointer to function: the cast is between two
 *       other kinds of value, and the rule stays silent;</li>
 *   <li>one side is a pointer to function and the other one is not: that
 *       is the cast the clause forbids, and the rule reports it.</li>
 * </ul>
 */
public final class FunctionPointerCastChecker extends AbstractStyleCheck {

    public FunctionPointerCastChecker() {
        super("function-pointer-cast", "cast between a function pointer and another type",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        boolean sourceIsFunctionPointer = isFunctionPointer(operandType(cast));
        boolean targetIsFunctionPointer = isFunctionPointer(targetType(cast));
        if (sourceIsFunctionPointer == targetIsFunctionPointer) return;
        flag(ctx, cast, "cast between a function pointer and another type");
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

    /** True when the type is a pointer to a function. */
    private static boolean isFunctionPointer(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IPointerType pointer)) return false;
        IType pointee = resolve(pointer.getType());
        return pointee instanceof IFunctionType;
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
