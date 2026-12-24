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
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dtor-non-polymorphic".
 *
 * <p>Detects: a class that has virtual member functions but whose destructor
 * is not virtual.</p>
 *
 * <p>Such a class can be destroyed correctly only when the static type of
 * the handle is the type of the object. A handle to a base class destroys
 * the base part and leaves the derived part, and the destructor of the
 * derived class never runs. The class therefore behaves correctly as long
 * as nobody holds a base handle, which is exactly what a polymorphic class
 * invites.</p>
 *
 * <p>A class without virtual functions is not reported: there is no handle
 * that could point at a different type.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 15.0.1 asks for: the special
 * member functions shall be provided appropriately.</p>
 */
public final class DtorNonPolymorphicChecker extends AbstractStyleCheck {

    public DtorNonPolymorphicChecker() {
        super("dtor-non-polymorphic", "polymorphic class without a virtual destructor",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        boolean polymorphic = false;
        boolean hasDestructor = false;
        boolean virtualDestructor = false;
        for (IASTFunctionDeclarator declarator : memberFunctions(spec)) {
            IASTDeclSpecifier declSpec = declSpecifierOf(declarator);
            boolean isVirtual = declSpec instanceof ICPPASTDeclSpecifier cpp && cpp.isVirtual();
            String name = functionName(declarator);
            boolean isDestructor = name != null && name.startsWith("~");
            if (isDestructor) {
                hasDestructor = true;
                if (isVirtual) virtualDestructor = true;
            } else if (isVirtual) {
                polymorphic = true;
            }
        }
        if (!polymorphic) return;
        if (hasDestructor && virtualDestructor) return;
        flag(ctx, spec, "polymorphic class without a virtual destructor");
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

    /** The declaration specifier a function declarator belongs to. */
    private static IASTDeclSpecifier declSpecifierOf(IASTFunctionDeclarator declarator) {
        for (IASTNode cur = declarator.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) return fn.getDeclSpecifier();
            if (cur instanceof IASTSimpleDeclaration decl) return decl.getDeclSpecifier();
        }
        return null;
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
