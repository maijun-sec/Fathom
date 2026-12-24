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
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMethod;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "special-memfn-side-effect".
 *
 * <p>Detects: a special member function - a constructor, a destructor or an
 * assignment operator - whose body calls code outside the class.</p>
 *
 * <p>A special member function is called by the compiler and by the
 * container that holds the object, at moments the caller does not choose: a
 * copy during a reallocation, a destruction during an unwind. Code that
 * runs there - a log line, a write to a file, a call into another layer -
 * happens at a point the caller cannot see, cannot order and cannot
 * suppress, and it runs again every time the object is copied.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 15.0.1 asks for: the special
 * member functions shall be provided appropriately.</p>
 */
public final class SpecialMemfnSideEffectChecker extends AbstractStyleCheck {

    public SpecialMemfnSideEffectChecker() {
        super("special-memfn-side-effect",
              "special member function with an unexpected side effect",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        IASTCompositeTypeSpecifier owner = enclosingType(fn);
        if (owner == null) return;
        String className = className(owner);
        String name = fn.getDeclarator() == null ? null : functionName(fn.getDeclarator());
        if (!isSpecialMemberFunction(name, className)) return;
        IASTStatement body = fn.getBody();
        if (body == null) return;
        if (!callsOutsideClass(body, owner, className)) return;
        flag(ctx, fn, "special member function calls code outside the class");
    }

    /** Whether the function is one of the special member functions. */
    private static boolean isSpecialMemberFunction(String name, String className) {
        if (name == null || name.isEmpty()) return false;
        if (name.startsWith("~")) return true;
        if (name.equals(className)) return true;
        return name.startsWith("operator") && "=".equals(name.substring(7).trim());
    }

    /** Whether the body calls a function that is not a member of the class. */
    private static boolean callsOutsideClass(IASTNode node,
                                             IASTCompositeTypeSpecifier owner,
                                             String className) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTFunctionCallExpression call) {
                if (callsOutsideClass(call, owner, className)) return true;
            }
            if (callsOutsideClass(child, owner, className)) return true;
        }
        return false;
    }

    /** Whether the call reaches a function outside the class. */
    private static boolean callsOutsideClass(IASTFunctionCallExpression call,
                                             IASTCompositeTypeSpecifier owner,
                                             String className) {
        if (!(call.getFunctionNameExpression() instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        if (name == null) return false;
        char[] chars = name.toCharArray();
        if (chars == null) return false;
        String called = new String(chars);
        IBinding binding = name.resolveBinding();
        if (binding instanceof ICPPMethod method) {
            ICPPClassType classOwner = method.getClassOwner();
            if (classOwner != null && classOwner.getName() != null
                    && classOwner.getName().equals(className)) {
                return false;
            }
            return true;
        }
        if (binding != null) return true;
        // The parser did not resolve the callee: a member of this class is
        // still a member, anything else is outside.
        return !declaresMember(owner, called);
    }

    /** Whether the class declares a member function with that name. */
    private static boolean declaresMember(IASTCompositeTypeSpecifier owner, String name) {
        for (IASTFunctionDeclarator declarator : memberFunctions(owner)) {
            if (name.equals(functionName(declarator))) return true;
        }
        return false;
    }

    /**
     * The member functions declared in a class, declarations and definitions
     * alike.
     */
    private static List<IASTFunctionDeclarator> memberFunctions(IASTCompositeTypeSpecifier owner) {
        List<IASTFunctionDeclarator> out = new ArrayList<>();
        for (IASTNode child : owner.getChildren()) {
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
