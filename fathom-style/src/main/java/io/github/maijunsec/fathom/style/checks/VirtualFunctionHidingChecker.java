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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "virtual-function-hiding".
 *
 * <p>Detects: a derived class that declares a function with the name of a
 * function it inherits, without extending it.</p>
 *
 * <p>Hiding is not overriding. A call through a pointer to the base class
 * still reaches the base function, while a call through the derived type
 * reaches the other one, so the same name means two different things
 * depending on the static type of the handle. The reader has to know both
 * declarations to see what a call does.</p>
 *
 * <p>A function that carries {@code override} or {@code final} extends the
 * inherited one and is not reported. This is the shape MISRA C++:2023 rule
 * 6.4.2 asks for: a derived class shall not conceal an inherited
 * function.</p>
 *
 * <p>The finding sits on the member that conceals, not on the class that
 * declares it: the member is the thing a reader has to change.</p>
 */
public final class VirtualFunctionHidingChecker extends AbstractStyleCheck {

    public VirtualFunctionHidingChecker() {
        super("virtual-function-hiding", "derived class hides an inherited function",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCompositeTypeSpecifier spec)) return;
        List<ICPPClassType> bases = baseTypes(spec);
        if (bases.isEmpty()) return;
        Set<String> inherited = inheritedNames(bases);
        if (inherited.isEmpty()) return;
        String className = className(spec);
        for (IASTFunctionDeclarator declarator : memberFunctions(spec)) {
            if (extendsInherited(declarator)) continue;
            String name = functionName(declarator);
            if (name == null || name.isEmpty()) continue;
            if (name.startsWith("~")) continue;
            if (name.equals(className)) continue;
            if (!inherited.contains(name)) continue;
            flag(ctx, declarator, "derived class hides the inherited function '" + name + "'");
        }
    }

    /** Whether the function extends the inherited one rather than hiding it. */
    private static boolean extendsInherited(IASTFunctionDeclarator declarator) {
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return false;
        return cpp.isOverride() || cpp.isFinal();
    }

    /** The names of the functions the base classes bring in. */
    private static Set<String> inheritedNames(List<ICPPClassType> bases) {
        Set<String> names = new HashSet<>();
        for (ICPPClassType base : bases) {
            for (ICPPMethod method : base.getMethods()) {
                String name = method.getName();
                if (name != null && !name.isEmpty()) names.add(name);
            }
        }
        return names;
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

    /**
     * The member functions declared in a class, declarations and definitions
     * alike.
     */
    private static List<IASTFunctionDeclarator> memberFunctions(IASTCompositeTypeSpecifier spec) {
        List<IASTFunctionDeclarator> out = new ArrayList<>();
        for (IASTNode child : spec.getChildren()) {
            if (child instanceof IASTFunctionDefinition fn) {
                if (fn.getDeclarator() != null) out.add(fn.getDeclarator());
                continue;
            }
            if (!(child instanceof IASTSimpleDeclaration decl)) continue;
            for (IASTNode kid : decl.getChildren()) {
                if (kid instanceof IASTFunctionDefinition fn && fn.getDeclarator() != null) {
                    out.add(fn.getDeclarator());
                }
            }
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator instanceof IASTFunctionDeclarator fd) out.add(fd);
            }
        }
        return out;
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
        ICPPASTOperatorName op = findOperatorName(declarator);
        if (op != null) {
            char[] chars = op.toCharArray();
            return chars == null ? "" : new String(chars);
        }
        IASTName name = declarator.getName();
        if (name == null) return null;
        char[] chars = name.toCharArray();
        if (chars == null) return null;
        String text = new String(chars);
        int colon = text.lastIndexOf("::");
        return colon < 0 ? text : text.substring(colon + 2);
    }

    /** The operator name of a declarator, when it has one. */
    private static ICPPASTOperatorName findOperatorName(IASTNode node) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof ICPPASTOperatorName op) return op;
            ICPPASTOperatorName nested = findOperatorName(child);
            if (nested != null) return nested;
        }
        return null;
    }
}
