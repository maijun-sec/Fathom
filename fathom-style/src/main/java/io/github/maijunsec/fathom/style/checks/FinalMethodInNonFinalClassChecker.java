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
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "final-method-non-final".
 *
 * <p>Detects: a member function marked {@code final} in a class that is not
 * itself final.</p>
 *
 * <p>The {@code final} keyword on a method says "no class derived from this
 * one may replace this method". It is a statement about the family of
 * classes below this one, so it is only meaningful while the class can still
 * be derived from. In a class that is final the method cannot be replaced
 * anyway, and the keyword documents an intention that the class itself has
 * already settled.</p>
 *
 * <p>The finding is placed on the class rather than on the method: what is
 * inconsistent is the class, which asks for a guarantee that it has already
 * taken away.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 13.3.1 asks for.</p>
 */
public final class FinalMethodInNonFinalClassChecker extends AbstractStyleCheck {

    public FinalMethodInNonFinalClassChecker() {
        super("final-method-non-final", "final method in a class that is not final",
              REQUIRED, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator declarator) {
            // A member function that has a body is reported through its
            // function definition, not twice.
            if (declarator.getParent() instanceof IASTFunctionDefinition) return;
            check(declarator, ctx);
        }
    }

    /** Reports the class of a final method that sits in a class that is not final. */
    private void check(IASTFunctionDeclarator declarator, StyleContext ctx) {
        if (declarator == null) return;
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return;
        if (!cpp.isFinal()) return;
        IASTCompositeTypeSpecifier owner = enclosingType(declarator);
        if (owner == null) return;
        if (owner instanceof ICPPASTCompositeTypeSpecifier cppOwner && cppOwner.isFinal()) {
            return;
        }
        flag(ctx, owner, "class declares a final method but the class itself is not final");
    }

    /** The class or struct the function belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
