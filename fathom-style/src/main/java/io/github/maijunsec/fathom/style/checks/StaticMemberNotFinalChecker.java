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
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMember;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTVisibilityLabel;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "static-member-not-final".
 *
 * <p>Detects: a public static data member that is not final.</p>
 *
 * <p>A public static data member is part of the class interface, but
 * because it is not final every translation unit may write to it, so the
 * value of the object differs from one translation unit to the next. A
 * static member that is final has one value for the whole program.</p>
 *
 * <p>Only members that are public and static are reported. A private or
 * protected static member cannot be written from outside the class, so the
 * value stays under the class's control.</p>
 */
public final class StaticMemberNotFinalChecker extends AbstractStyleCheck {

    public StaticMemberNotFinalChecker() {
        super("static-member-not-final", "public static data member is not final",
              REQUIRED, IASTFieldDeclarator.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFieldDeclarator field) {
            if (belongsToDeclaration(field)) return;
            checkMember(field, ctx);
            return;
        }
        if (node instanceof IASTSimpleDeclaration decl) {
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                checkMember(declarator, ctx);
            }
        }
    }

    /**
     * Whether the field declarator belongs to a simple declaration, which
     * reports it in its own right.
     */
    private static boolean belongsToDeclaration(IASTFieldDeclarator field) {
        for (IASTNode cur = field.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration) return true;
        }
        return false;
    }

    /** Reports the declarator when it is a public static member without a final type. */
    private void checkMember(IASTDeclarator declarator, StyleContext ctx) {
        IASTSimpleDeclaration decl = enclosingDeclaration(declarator);
        if (decl == null) return;
        IASTCompositeTypeSpecifier owner = enclosingType(decl);
        if (owner == null) return;
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return;
        if (spec.getStorageClass() != IASTDeclSpecifier.sc_static) return;
        if (spec.isConst()) return;
        if (spec instanceof ICPPASTDeclSpecifier cpp && cpp.isConstexpr()) return;
        if (!isPublic(declarator, decl, owner)) return;
        flag(ctx, declarator, "public static data member is not final");
    }

    /** The declaration the declarator belongs to. */
    private static IASTSimpleDeclaration enclosingDeclaration(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration decl) return decl;
        }
        return null;
    }

    /** The class or struct the declaration belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }

    /**
     * Whether the member is public.
     *
     * <p>The visibility of a member is taken from its binding when the
     * parser resolved it. Otherwise it follows the last access label that
     * precedes the member in the class body; a class starts private and a
     * struct starts public.</p>
     */
    private static boolean isPublic(IASTDeclarator declarator,
                                    IASTSimpleDeclaration decl,
                                    IASTCompositeTypeSpecifier owner) {
        IASTName name = declarator.getName();
        if (name != null) {
            IBinding binding = name.getBinding();
            if (binding instanceof ICPPMember member) {
                return member.getVisibility() == ICPPMember.v_public;
            }
        }
        int visibility = owner.getKey() == IASTCompositeTypeSpecifier.k_struct
                ? ICPPASTVisibilityLabel.v_public
                : ICPPASTVisibilityLabel.v_private;
        int memberOffset = offsetOf(decl);
        for (IASTNode child : owner.getChildren()) {
            if (!(child instanceof ICPPASTVisibilityLabel label)) continue;
            int labelOffset = offsetOf(child);
            if (memberOffset < 0 || labelOffset < 0) continue;
            if (labelOffset < memberOffset) visibility = label.getVisibility();
        }
        return visibility == ICPPASTVisibilityLabel.v_public;
    }

    /** The offset of a node in its file, or {@code -1} when unknown. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (UnsupportedOperationException ex) {
            return -1;
        }
    }
}
