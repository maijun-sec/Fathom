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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IParameter;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throwing-move".
 *
 * <p>Detects: a copy or move constructor, or a copy or move assignment
 * operator, that can throw.</p>
 *
 * <p>Two shapes are reported. A copy or move operation that takes its
 * argument by value copies the argument first, and that copy can throw, so
 * the operation is not the cheap transfer of ownership it looks like. A
 * move operation that is not declared {@code noexcept} can throw as well,
 * and a container that cannot use a throwing move has to fall back to
 * copying - which it then has to be able to do without throwing.</p>
 *
 * <p>The defect is in the signature, so a declaration is reported as well
 * as a definition.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 15.0.2 asks for: the copy and
 * move member functions shall have appropriate signatures.</p>
 */
public final class ThrowingMoveChecker extends AbstractStyleCheck {

    public ThrowingMoveChecker() {
        super("throwing-move", "copy or move operation that can throw",
              ADVISORY, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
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

    /** Reports a copy or move operation that can throw. */
    private void check(IASTFunctionDeclarator declarator, IASTNode reported, StyleContext ctx) {
        if (declarator == null || reported == null) return;
        IASTCompositeTypeSpecifier owner = enclosingType(declarator);
        if (owner == null) return;
        String className = className(owner);
        String name = functionName(declarator);
        if (name == null || name.isEmpty()) return;
        boolean constructor = name.equals(className);
        boolean assignment = isAssignmentOperator(name);
        if (!constructor && !assignment) return;
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return;
        IASTParameterDeclaration[] parameters = cpp.getParameters();
        if (parameters.length != 1) return;
        IASTParameterDeclaration parameter = parameters[0];
        if (!isClassType(parameter, className)) return;
        IASTDeclarator paramDeclarator = parameter.getDeclarator();
        boolean byValue = paramDeclarator == null
                || paramDeclarator.getPointerOperators().length == 0;
        if (byValue) {
            flag(ctx, reported,
                    "copy or move operation takes its argument by value, "
                            + "so the extra copy can throw");
            return;
        }
        if (!isRValueReference(parameter)) return;
        if (cpp.getNoexceptExpression() != null) return;
        flag(ctx, reported, "move operation is not noexcept, so the move can throw");
    }

    /** Whether the parameter is an rvalue reference. */
    private static boolean isRValueReference(IASTParameterDeclaration parameter) {
        String signature = parameter.getRawSignature();
        return signature != null && signature.contains("&&");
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
