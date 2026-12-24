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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPBase;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "base-dtor-not-virtual".
 *
 * <p>Detects: a class that declares a virtual member function and a
 * destructor that is not virtual.</p>
 *
 * <p>Such a class is used polymorphically - it has virtual functions, so it
 * is meant to be handled through a pointer or a reference to the base - but
 * deleting it through such a pointer calls the base destructor only, and
 * the resources of the derived part are never released. The destructor of a
 * polymorphic class has to be virtual.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the composite type specifier of a class. The
 * member functions the class declares are examined: the class is reported
 * when it declares at least one virtual member function and also declares a
 * destructor that is not virtual.</p>
 *
 * <p>A member function that overrides a virtual member function of a base
 * class counts as virtual, even when it does not repeat the {@code virtual}
 * keyword, and so does a destructor that overrides a virtual destructor. A
 * class that declares no destructor at all is not reported - its destructor
 * is generated, and a generated destructor does not carry the spelling this
 * rule is about.</p>
 */
public final class BaseDtorNotVirtualChecker extends AbstractStyleCheck {

    public BaseDtorNotVirtualChecker() {
        super("base-dtor-not-virtual", "polymorphic class with a non-virtual destructor",
                REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        boolean hasVirtualMethod = false;
        boolean hasDestructor = false;
        boolean virtualDestructor = false;
        for (IASTDeclaration member : spec.getMembers()) {
            IASTName name = memberName(member);
            if (name == null) continue;
            ICPPMethod method = methodOf(name);
            if (method == null) continue;
            if (method.isDestructor() || isDestructorName(name)) {
                hasDestructor = true;
                if (isVirtualDestructor(method)) virtualDestructor = true;
                continue;
            }
            if (isVirtualDispatchable(method)) hasVirtualMethod = true;
        }
        if (!hasVirtualMethod) return;
        if (!hasDestructor || virtualDestructor) return;
        flag(ctx, spec, "polymorphic class with a non-virtual destructor");
    }

    /** The name of the function a member declaration declares. */
    private static IASTName memberName(IASTDeclaration member) {
        if (member instanceof IASTFunctionDefinition fn) {
            return fn.getDeclarator() == null ? null : fn.getDeclarator().getName();
        }
        if (member instanceof org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration sd) {
            for (org.eclipse.cdt.core.dom.ast.IASTDeclarator d : sd.getDeclarators()) {
                if (d instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator fd) {
                    return fd.getName();
                }
            }
        }
        return null;
    }

    /** The member function a name resolves to, or {@code null}. */
    private static ICPPMethod methodOf(IASTName name) {
        try {
            if (name.resolveBinding() instanceof ICPPMethod method) return method;
        } catch (RuntimeException ex) {
            return null;
        }
        return null;
    }

    /** Whether the name is the name of a destructor. */
    private static boolean isDestructorName(IASTName name) {
        String raw = name.getRawSignature();
        return raw != null && raw.trim().startsWith("~");
    }

    /**
     * Whether a member function is dispatched virtually: it either carries
     * the {@code virtual} specifier or it overrides a virtual member function
     * of a base class.
     */
    private static boolean isVirtualDispatchable(ICPPMethod method) {
        if (method.isVirtual()) return true;
        ICPPClassType owner = ownerOf(method);
        if (owner == null) return false;
        String name = method.getName();
        if (name == null) return false;
        return declaresVirtualByName(owner, name);
    }

    /** Whether the class or one of its bases declares a virtual method of that name. */
    private static boolean declaresVirtualByName(ICPPClassType type, String name) {
        for (ICPPMethod method : declaredMethods(type)) {
            if (method.isVirtual() && name.equals(method.getName())) return true;
        }
        for (ICPPBase base : basesOf(type)) {
            IType baseType = base.getBaseClassType();
            if (baseType instanceof ICPPClassType cls && declaresVirtualByName(cls, name)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a destructor is dispatched virtually: it either carries the
     * {@code virtual} specifier or it overrides a virtual destructor of a base
     * class.
     */
    private static boolean isVirtualDestructor(ICPPMethod method) {
        if (method.isVirtual()) return true;
        ICPPClassType owner = ownerOf(method);
        if (owner == null) return false;
        return declaresVirtualDestructor(owner);
    }

    /** Whether the class or one of its bases declares a virtual destructor. */
    private static boolean declaresVirtualDestructor(ICPPClassType type) {
        for (ICPPMethod method : declaredMethods(type)) {
            if (method.isDestructor() && method.isVirtual()) return true;
        }
        for (ICPPBase base : basesOf(type)) {
            IType baseType = base.getBaseClassType();
            if (baseType instanceof ICPPClassType cls && declaresVirtualDestructor(cls)) {
                return true;
            }
        }
        return false;
    }

    /** The methods a class declares itself. */
    private static ICPPMethod[] declaredMethods(ICPPClassType type) {
        try {
            ICPPMethod[] methods = type.getDeclaredMethods();
            return methods == null ? new ICPPMethod[0] : methods;
        } catch (RuntimeException ex) {
            return new ICPPMethod[0];
        }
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

    /** The class that declares a member function. */
    private static ICPPClassType ownerOf(ICPPMethod method) {
        try {
            return method.getClassOwner();
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
