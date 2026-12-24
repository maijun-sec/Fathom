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
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "mutable-data-member".
 *
 * <p>Detects: a data member declared {@code mutable}.</p>
 *
 * <p>A {@code mutable} data member may be changed through a const handle:
 * the const-ness of the object does not reach it. The member therefore
 * escapes the contract the rest of the class keeps, and a reader who sees
 * {@code const} on the object has to know which members are exempt.</p>
 *
 * <p>The usual reason for a mutable member is a cache or a lazily computed
 * value; such a member belongs in a separate helper object rather than in
 * the class whose value it caches.</p>
 */
public final class MutableDataMemberChecker extends AbstractStyleCheck {

    public MutableDataMemberChecker() {
        super("mutable-data-member", "mutable data member",
              ADVISORY, IASTFieldDeclarator.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFieldDeclarator field) {
            // A bit-field member is also the declarator of a simple
            // declaration, and the declaration reports it.
            if (belongsToDeclaration(field)) return;
            check(field, ctx);
            return;
        }
        if (!(node instanceof IASTSimpleDeclaration decl)) return;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            check(declarator, ctx);
        }
    }

    /** Reports the declarator when it declares a mutable member. */
    private void check(IASTDeclarator declarator, StyleContext ctx) {
        IASTSimpleDeclaration decl = enclosingDeclaration(declarator);
        if (decl == null) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return;
        if (spec.getStorageClass() != IASTDeclSpecifier.sc_mutable) return;
        if (enclosingType(decl) == null) return;
        flag(ctx, declarator, "mutable data member");
    }

    /** Whether the field declarator belongs to a simple declaration. */
    private static boolean belongsToDeclaration(IASTFieldDeclarator field) {
        for (IASTNode cur = field.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration) return true;
        }
        return false;
    }

    /** The declaration the declarator belongs to. */
    private static IASTSimpleDeclaration enclosingDeclaration(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration decl) return decl;
        }
        return null;
    }

    /** The class or struct the declaration belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
