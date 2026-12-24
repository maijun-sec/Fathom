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
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCastExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "static-cast-polymorphic".
 *
 * <p>Detects: static_cast applied to a polymorphic class.</p>
 *
 * <p>A {@code static_cast} between related class types bypasses the virtual
 * dispatch the class was designed for. When the target class has virtual
 * functions the cast silently selects an implementation the dynamic type would
 * not have selected, so the rule reports it.</p>
 */
public final class StaticCastOnPolymorphicChecker extends AbstractStyleCheck {

    public StaticCastOnPolymorphicChecker() {
        super("static-cast-polymorphic", "static_cast applied to a polymorphic class",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        if (cast.getOperator() != ICPPASTCastExpression.op_static_cast) return;
        IType target = targetType(cast);
        if (target == null) return;
        IType classType = classOf(target);
        if (classType == null) return;
        if (!isPolymorphic(classType)) return;
        flag(ctx, cast, "static_cast applied to a polymorphic class");
    }

    /**
     * The class a cast target names: the type itself for a class cast, the
     * pointee for a pointer-to-class cast.
     */
    private static IType classOf(IType target) {
        IType resolved = resolve(target);
        if (resolved instanceof ICPPClassType) return resolved;
        if (resolved instanceof IPointerType pointer) {
            IType pointee = resolve(pointer.getType());
            if (pointee instanceof ICPPClassType) return pointee;
        }
        return null;
    }

    /** True when the class has at least one virtual method. */
    private static boolean isPolymorphic(IType classType) {
        if (!(classType instanceof ICPPClassType cls)) return false;
        ICPPMethod[] methods;
        try {
            methods = cls.getMethods();
        } catch (RuntimeException ex) {
            return false;
        }
        if (methods == null) return false;
        for (ICPPMethod method : methods) {
            if (method != null && method.isVirtual()) return true;
        }
        return false;
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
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
