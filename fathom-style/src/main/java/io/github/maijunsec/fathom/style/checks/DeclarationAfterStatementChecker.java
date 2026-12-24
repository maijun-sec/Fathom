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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "declaration-after-statement".
 *
 * <p>Detects: a declaration whose declarator is a function with an empty
 * parameter list - a declaration that reads like a function call.</p>
 *
 * <p>A declaration of that shape ends in {@code f();}, which is the shape of
 * a call to {@code f}. The reader has to look at the whole line to tell a
 * declaration from a statement, and a line that can be read both ways is
 * ambiguous.</p>
 *
 * <p>Only an empty parameter list is reported: that is the form a call
 * takes. A declaration with parameters - {@code f(int)} - cannot be read as
 * a call, because the argument list of a call holds expressions and not
 * types.</p>
 *
 * <p>A member declaration is not reported: a class body holds member
 * declarations and no statements, so a member declaration is never read as a
 * statement.</p>
 */
public final class DeclarationAfterStatementChecker extends AbstractStyleCheck {

    public DeclarationAfterStatementChecker() {
        super("declaration-after-statement", "declaration that reads like a function call",
              REQUIRED, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        if (isMemberDeclaration(decl)) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            if (!isCallShaped(declarator)) continue;
            flag(ctx, declarator, "declaration that reads like a function call");
            return;
        }
    }

    /** Whether the declarator is a function with an empty parameter list. */
    private static boolean isCallShaped(IASTDeclarator declarator) {
        if (!(declarator instanceof IASTStandardFunctionDeclarator fn)) return false;
        return fn.getParameters().length == 0;
    }

    /** Whether the declaration is a member of a class, a struct or a union. */
    private static boolean isMemberDeclaration(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier) return true;
        }
        return false;
    }
}
