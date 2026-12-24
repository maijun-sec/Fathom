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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IParameter;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "copy-ctor-without-copy-op".
 *
 * <p>Detects: a class that declares a copy constructor but no copy
 * assignment operator.</p>
 *
 * <p>The two functions belong together: one makes a new object out of an
 * old one, the other makes an old object into a new one. A class that
 * declares only the first one is copied into a new object but cannot be
 * assigned, so the code that wants to overwrite an existing object has to
 * destroy it and build a new one - or to reach for the members one by one,
 * which skips whatever the copy constructor does.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 15.0.1 asks for: the special
 * member functions shall be provided as a set.</p>
 */
public final class CopyCtorWithoutCopyAssignChecker extends AbstractStyleCheck {

    public CopyCtorWithoutCopyAssignChecker() {
        super("copy-ctor-without-copy-op",
              "user-declared copy constructor without copy assignment operator",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        String className = className(spec);
        if (className.isEmpty()) return;
        boolean copyConstructor = false;
        boolean copyAssignment = false;
        for (IASTFunctionDeclarator declarator : memberFunctions(spec)) {
            String name = functionName(declarator);
            if (name == null || name.isEmpty()) continue;
            if (name.equals(className)) {
                if (takesClassType(declarator, className)) copyConstructor = true;
            } else if (isAssignmentOperator(name)) {
                if (takesClassType(declarator, className)) copyAssignment = true;
            }
        }
        if (!copyConstructor || copyAssignment) return;
        flag(ctx, spec, "class declares a copy constructor but no copy assignment operator");
    }

    /** Whether the function takes one argument of the class type. */
    private static boolean takesClassType(IASTFunctionDeclarator declarator, String className) {
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return false;
        IASTParameterDeclaration[] parameters = cpp.getParameters();
        if (parameters.length != 1) return false;
        return isClassType(parameters[0], className);
    }

    /** Whether the parameter has the class type. */
    private static boolean isClassType(IASTParameterDeclaration parameter, String className) {
        if (parameter.getDeclSpecifier() != null) {
            String written = parameter.getDeclSpecifier().getRawSignature().trim();
            if (written.startsWith("const ")) written = written.substring(6).trim();
            int colon = written.lastIndexOf("::");
            if (colon >= 0) written = written.substring(colon + 2);
            if (written.equals(className)) return true;
        }
        if (parameter.getDeclarator() != null) {
            IASTName name = parameter.getDeclarator().getName();
            if (name != null) {
                IBinding binding = name.resolveBinding();
                if (binding instanceof IParameter bound) {
                    IType type = bound.getType();
                    if (type instanceof ICPPClassType classType) {
                        return className.equals(classType.getName());
                    }
                }
            }
        }
        return false;
    }

    /** Whether the name is that of an assignment operator. */
    private static boolean isAssignmentOperator(String name) {
        if (!name.startsWith("operator")) return false;
        return "=".equals(name.substring("operator".length()).trim());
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
