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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "friend-class-declaration".
 *
 * <p>Detects: a {@code friend} declaration that names a class.</p>
 *
 * <p>A friend class is given access to the private part of the class that
 * declares it, and it is given that access without being named in the
 * interface: the compiler checks the access, but a reader of the class
 * cannot see which other classes may reach into it. The coupling is
 * invisible at the point of use.</p>
 *
 * <p>A {@code friend} declaration that names a function is not reported
 * here: it grants access to one function rather than to a whole class.</p>
 */
public final class FriendClassDeclarationChecker extends AbstractStyleCheck {

    public FriendClassDeclarationChecker() {
        super("friend-class-declaration", "friend class declaration",
              ADVISORY, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (!(spec instanceof ICPPASTDeclSpecifier cpp)) return;
        if (!cpp.isFriend()) return;
        if (declaresFunction(decl)) return;
        flag(ctx, decl, "friend class declaration");
    }

    /** Whether the declaration declares a function rather than a type. */
    private static boolean declaresFunction(IASTSimpleDeclaration decl) {
        for (IASTNode child : decl.getChildren()) {
            if (child instanceof IASTFunctionDefinition) return true;
            if (child instanceof IASTFunctionDeclarator) return true;
        }
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            if (declarator instanceof IASTFunctionDeclarator) return true;
        }
        return false;
    }
}
