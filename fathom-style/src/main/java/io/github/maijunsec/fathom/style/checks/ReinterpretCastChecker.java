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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCastExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "reinterpret-cast".
 *
 * <p>Detects: a reinterpret_cast outside byte-level reinterpretation.</p>
 *
 * <p>A {@code reinterpret_cast} is acceptable when it is used to look at the
 * raw bytes of an object - that is, when the target type is a character type
 * or a pointer to a character type. Every other use reinterprets a value in a
 * way the type system cannot check, and is reported here.</p>
 */
public final class ReinterpretCastChecker extends AbstractStyleCheck {

    public ReinterpretCastChecker() {
        super("reinterpret-cast", "reinterpret_cast outside byte-level reinterpretation",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        if (cast.getOperator() != ICPPASTCastExpression.op_reinterpret_cast) return;
        IType target = targetType(cast);
        if (target == null) return;
        if (isByteLevel(target)) return;
        flag(ctx, cast, "reinterpret_cast outside byte-level reinterpretation");
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * True when the type is a character type or a pointer to one, which is
     * the shape a byte-level reinterpretation has.
     */
    private static boolean isByteLevel(IType type) {
        IType resolved = resolve(type);
        if (resolved == null) return false;
        if (resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic) {
            return isCharacterKind(basic);
        }
        if (resolved instanceof org.eclipse.cdt.core.dom.ast.IPointerType pointer) {
            IType pointee = pointer.getType();
            if (pointee instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic) {
                return isCharacterKind(basic);
            }
        }
        return false;
    }

    private static boolean isCharacterKind(org.eclipse.cdt.core.dom.ast.IBasicType basic) {
        org.eclipse.cdt.core.dom.ast.IBasicType.Kind kind = basic.getKind();
        return kind == org.eclipse.cdt.core.dom.ast.IBasicType.Kind.eChar
                || kind == org.eclipse.cdt.core.dom.ast.IBasicType.Kind.eChar8;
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
