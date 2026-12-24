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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPBase;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPConstructor;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "virtual-call-in-ctor".
 *
 * <p>Detects: a virtual call in a constructor or in a destructor.</p>
 *
 * <p>While a constructor of a class runs, the dynamic type of the object is
 * the class whose constructor is running, so a virtual call dispatched from
 * the constructor never reaches the override of a more derived class. The
 * same holds for a destructor, where the dynamic type has already been
 * changed to the base class. A virtual call in either place therefore runs
 * an implementation the caller did not ask for, and the effect often is that
 * a derived member is read before it has been constructed.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition. A definition whose
 * name resolves to a constructor or to a destructor is searched for calls; a
 * call whose callee resolves to a virtual member function of the enclosing
 * class or of one of its base classes is reported. A member function that
 * overrides a virtual member function counts as virtual, even when it does
 * not repeat the {@code virtual} keyword.</p>
 */
public final class VirtualCallInConstructorChecker extends AbstractStyleCheck {

    public VirtualCallInConstructorChecker() {
        super("virtual-call-in-ctor", "virtual call in a constructor or destructor",
                REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!isConstructorOrDestructor(fn)) return;
        ICPPClassType owner = enclosingClassType(fn);
        if (owner == null) return;
        for (IASTNode child : fn.getChildren()) {
            if (child != null) reportVirtualCalls(child, owner, ctx);
        }
    }

    /** Reports every virtual call in the subtree of {@code node}. */
    private void reportVirtualCalls(IASTNode node, ICPPClassType owner, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            ICPPMethod callee = calleeOf(call);
            if (callee != null && isVirtualDispatchable(callee) && isOwnerOrBase(callee, owner)) {
                flag(ctx, call, "virtual call to '" + callee.getName()
                        + "' in a constructor or destructor");
            }
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid != null) reportVirtualCalls(kid, owner, ctx);
        }
    }

    /** The member function a call names, or {@code null} when it names none. */
    private static ICPPMethod calleeOf(IASTFunctionCallExpression call) {
        if (!(call.getFunctionNameExpression() instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        try {
            if (name.resolveBinding() instanceof ICPPMethod method) return method;
        } catch (RuntimeException ex) {
            return null;
        }
        return null;
    }

    /**
     * Whether a member function is dispatched virtually.
     *
     * <p>A member function that carries the {@code virtual} specifier is
     * dispatched virtually, and so is a member function that overrides one
     * that is: the override does not repeat the specifier, but the call is
     * dispatched to it just the same. CDT reports only the specifier, so the
     * base classes have to be consulted for the second case.</p>
     */
    private static boolean isVirtualDispatchable(ICPPMethod method) {
        if (method.isVirtual()) return true;
        ICPPClassType owner = ownerOf(method);
        if (owner == null) return false;
        return declaresVirtualByName(owner, method.getName());
    }

    /** Whether the class or one of its bases declares a virtual method of that name. */
    private static boolean declaresVirtualByName(ICPPClassType type, String name) {
        if (name == null) return false;
        ICPPMethod[] methods;
        try {
            methods = type.getDeclaredMethods();
        } catch (RuntimeException ex) {
            return false;
        }
        if (methods != null) {
            for (ICPPMethod method : methods) {
                if (method == null) continue;
                if (method.isVirtual() && name.equals(method.getName())) return true;
            }
        }
        for (ICPPBase base : basesOf(type)) {
            IType baseType = base.getBaseClassType();
            if (baseType instanceof ICPPClassType cls && declaresVirtualByName(cls, name)) {
                return true;
            }
        }
        return false;
    }

    /** The base classes of a class. */
    private static ICPPBase[] basesOf(ICPPClassType type) {
        try {
            ICPPBase[] bases = type.getBases();
            return bases == null ? new ICPPBase[0] : bases;
        } catch (RuntimeException ex) {
            return new ICPPBase[0];
        }
    }

    /** Whether the callee belongs to the class itself or to one of its bases. */
    private static boolean isOwnerOrBase(ICPPMethod callee, ICPPClassType owner) {
        ICPPClassType calleeOwner = ownerOf(callee);
        if (calleeOwner == null) return false;
        if (sameClass(calleeOwner, owner)) return true;
        for (ICPPBase base : basesOf(owner)) {
            if (base == null) continue;
            IType type = base.getBaseClassType();
            if (type instanceof ICPPClassType baseType && sameClass(baseType, calleeOwner)) {
                return true;
            }
        }
        return false;
    }

    /** The class that declares a member function. */
    private static ICPPClassType ownerOf(ICPPMethod method) {
        try {
            return method.getClassOwner();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Whether two class types are the same class. */
    private static boolean sameClass(ICPPClassType a, ICPPClassType b) {
        if (a == null || b == null) return false;
        String an = a.getName();
        String bn = b.getName();
        return an != null && an.equals(bn);
    }

    /** Whether a function definition is a constructor or a destructor. */
    private static boolean isConstructorOrDestructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        IASTName name = fn.getDeclarator().getName();
        try {
            if (name.resolveBinding() instanceof ICPPConstructor) return true;
            if (name.resolveBinding() instanceof ICPPMethod method && method.isDestructor()) {
                return true;
            }
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        String raw = name.getRawSignature();
        return raw != null && raw.trim().startsWith("~");
    }

    /** The class a function definition is a member of, or {@code null}. */
    private static ICPPClassType enclosingClassType(IASTNode node) {
        IASTCompositeTypeSpecifier spec = enclosingClassSpecifier(node);
        if (spec == null) return null;
        IASTName name = spec.getName();
        if (name == null) return null;
        try {
            if (name.resolveBinding() instanceof ICPPClassType type) return type;
        } catch (RuntimeException ex) {
            return null;
        }
        return null;
    }

    /** The class a node is a member of, or {@code null} at namespace scope. */
    private static IASTCompositeTypeSpecifier enclosingClassSpecifier(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
