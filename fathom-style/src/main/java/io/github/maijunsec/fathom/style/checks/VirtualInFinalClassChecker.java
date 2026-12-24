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
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "virtual-in-final-class".
 *
 * <p>Detects: a virtual member function declared in a final class.</p>
 *
 * <p>A final class cannot be derived from, so no object of a derived type
 * can exist and no call can reach the function through a pointer to a
 * derived class. The {@code virtual} keyword buys nothing and asks the
 * reader to look for a polymorphic use that cannot exist.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 13.3.1 asks for.</p>
 */
public final class VirtualInFinalClassChecker extends AbstractStyleCheck {

    public VirtualInFinalClassChecker() {
        super("virtual-in-final-class", "virtual function in a final class",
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

    /** Reports a virtual function that sits in a final class. */
    private void check(IASTFunctionDeclarator declarator, IASTNode reported, StyleContext ctx) {
        if (declarator == null || reported == null) return;
        IASTDeclSpecifier spec = declSpecifierOf(declarator);
        if (!(spec instanceof ICPPASTDeclSpecifier cpp)) return;
        if (!cpp.isVirtual()) return;
        IASTCompositeTypeSpecifier owner = enclosingType(declarator);
        if (!(owner instanceof ICPPASTCompositeTypeSpecifier cppOwner)) return;
        if (!cppOwner.isFinal()) return;
        flag(ctx, reported, "virtual function in a final class");
    }

    /** The declaration specifier a function declarator belongs to. */
    private static IASTDeclSpecifier declSpecifierOf(IASTFunctionDeclarator declarator) {
        for (IASTNode cur = declarator.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) return fn.getDeclSpecifier();
            if (cur instanceof IASTSimpleDeclaration decl) return decl.getDeclSpecifier();
        }
        return null;
    }

    /** The class or struct the function belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
