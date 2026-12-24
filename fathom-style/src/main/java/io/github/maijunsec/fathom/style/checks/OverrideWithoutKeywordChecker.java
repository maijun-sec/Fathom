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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "override-without-keyword".
 *
 * <p>Detects: a member function that overrides a virtual function of a base
 * class without being marked {@code override}.</p>
 *
 * <p>The {@code override} keyword makes the intent of the function part of
 * its declaration: it says that the function replaces the one of the base
 * class and that the compiler has checked that it really does. Without the
 * keyword the same signature is a declaration that hides the base function,
 * and the difference is invisible in the source.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 13.3.1 asks for: a virtual
 * member function shall be explicitly declared as {@code override} or
 * {@code final}.</p>
 */
public final class OverrideWithoutKeywordChecker extends AbstractStyleCheck {

    public OverrideWithoutKeywordChecker() {
        super("override-without-keyword",
              "virtual function overrides a base function without the override keyword",
              REQUIRED, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), fn, ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator declarator) {
            // A member function that has a body is reported through its
            // function definition, not twice.
            if (declarator.getParent() instanceof IASTFunctionDefinition) return;
            check(declarator, declarator, ctx);
        }
    }

    /** Reports a function that overrides a virtual base function silently. */
    private void check(IASTFunctionDeclarator declarator, IASTNode reported, StyleContext ctx) {
        if (declarator == null || reported == null) return;
        IASTCompositeTypeSpecifier owner = enclosingType(declarator);
        if (owner == null) return;
        if (declarator instanceof ICPPASTFunctionDeclarator cpp) {
            if (cpp.isOverride() || cpp.isFinal()) return;
        }
        String name = functionName(declarator);
        if (name == null || name.isEmpty()) return;
        if (name.startsWith("~")) return;
        if (name.equals(className(owner))) return;
        if (!overridesVirtualFunction(owner, name, parameterCount(declarator))) return;
        flag(ctx, reported,
                "virtual function overrides a base function without the override keyword");
    }

    /** Whether a virtual function of a base class has the same name and arity. */
    private static boolean overridesVirtualFunction(IASTCompositeTypeSpecifier owner,
                                                    String name,
                                                    int parameters) {
        for (ICPPClassType base : baseTypes(owner)) {
            for (ICPPMethod method : base.getMethods()) {
                if (!method.isVirtual()) continue;
                if (!name.equals(method.getName())) continue;
                if (parameters >= 0 && parameterCount(method) != parameters) continue;
                return true;
            }
        }
        return false;
    }

    /** The number of parameters of a bound method, or {@code -1}. */
    private static int parameterCount(ICPPMethod method) {
        try {
            if (method.getType() == null) return -1;
            return method.getType().getParameterTypes().length;
        } catch (RuntimeException ex) {
            return -1;
        }
    }

    /** The number of parameters of a declared function, or {@code -1}. */
    private static int parameterCount(IASTFunctionDeclarator declarator) {
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return -1;
        return cpp.getParameters().length;
    }

    /** The base class types of a class. */
    private static List<ICPPClassType> baseTypes(IASTCompositeTypeSpecifier spec) {
        List<ICPPClassType> out = new ArrayList<>();
        if (!(spec instanceof ICPPASTCompositeTypeSpecifier cpp)) return out;
        for (ICPPASTCompositeTypeSpecifier.ICPPASTBaseSpecifier base : cpp.getBaseSpecifiers()) {
            IASTName name = base.getName();
            if (name == null) continue;
            IBinding binding = name.resolveBinding();
            if (binding instanceof ICPPClassType type) out.add(type);
        }
        return out;
    }

    /** The class or struct the function belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }

    /** The name of the class. */
    private static String className(IASTCompositeTypeSpecifier spec) {
        IASTName name = spec.getName();
        if (name == null) return "";
        char[] chars = name.toCharArray();
        return chars == null ? "" : new String(chars);
    }

    /** The name of a function, without the class qualifier. */
    private static String functionName(IASTFunctionDeclarator declarator) {
        IASTName name = declarator.getName();
        if (name == null) return null;
        char[] chars = name.toCharArray();
        if (chars == null) return null;
        String text = new String(chars);
        int colon = text.lastIndexOf("::");
        return colon < 0 ? text : text.substring(colon + 2);
    }
}
