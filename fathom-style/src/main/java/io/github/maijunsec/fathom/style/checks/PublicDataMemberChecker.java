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
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFieldDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMember;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTVisibilityLabel;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "public-data-member".
 *
 * <p>Detects: a public non-static data member of a class whose data members
 * do not all have the same access level.</p>
 *
 * <p>A class that keeps some of its data members private and exposes the
 * rest publicly has two contracts at once: the private part says "this is
 * not yours to touch", the public part says "this is yours to touch". A
 * caller cannot tell which one holds, so the class has to be read before it
 * can be used, and a change to the interface is a change to every caller
 * that used the public part.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 14.1.1 asks for: the non-static
 * data members of a class are either all private or all public. A class whose
 * data members are all public is not reported - it is the other half of the
 * rule, and it is a legitimate choice. A class that mixes the two is
 * reported once per public data member.</p>
 */
public final class PublicDataMemberChecker extends AbstractStyleCheck {

    public PublicDataMemberChecker() {
        super("public-data-member",
              "public data member in a class whose data members mix access levels",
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

    /** Reports the declarator when it is a public data member of a mixed class. */
    private void check(IASTDeclarator declarator, StyleContext ctx) {
        IASTSimpleDeclaration decl = enclosingDeclaration(declarator);
        if (decl == null) return;
        IASTCompositeTypeSpecifier owner = enclosingType(decl);
        if (owner == null) return;
        if (accessLevel(declarator.getName(), decl, owner) != ICPPASTVisibilityLabel.v_public) {
            return;
        }
        if (!mixesAccessLevels(owner, ICPPASTVisibilityLabel.v_public)) return;
        flag(ctx, declarator,
                "public data member in a class whose data members mix access levels");
    }

    /**
     * Whether the class has data members with the given access level and
     * data members with a different one.
     */
    private static boolean mixesAccessLevels(IASTCompositeTypeSpecifier owner, int level) {
        boolean same = false;
        boolean other = false;
        for (IASTNode child : owner.getChildren()) {
            if (!(child instanceof IASTSimpleDeclaration decl)) continue;
            if (!isDataMember(decl)) continue;
            int memberLevel = accessLevel(decl.getDeclarators().length > 0
                    ? decl.getDeclarators()[0].getName() : null, decl, owner);
            if (memberLevel == level) same = true;
            else other = true;
        }
        return same && other;
    }

    /** Whether the declaration introduces a data member. */
    private static boolean isDataMember(IASTSimpleDeclaration decl) {
        IASTDeclSpecifier spec = decl.getDeclSpecifier();
        if (spec == null) return false;
        if (spec instanceof IASTCompositeTypeSpecifier) return false;
        if (spec instanceof IASTEnumerationSpecifier) return false;
        int storage = spec.getStorageClass();
        if (storage == IASTDeclSpecifier.sc_typedef) return false;
        if (storage == IASTDeclSpecifier.sc_static) return false;
        if (decl.getDeclarators().length == 0) return false;
        for (IASTDeclarator declarator : decl.getDeclarators()) {
            if (declarator instanceof IASTFunctionDeclarator) return false;
        }
        for (IASTNode child : decl.getChildren()) {
            if (child instanceof IASTFunctionDefinition) return false;
        }
        return true;
    }

    /**
     * The access level of a member.
     *
     * <p>The binding of the member carries its visibility. When the parser
     * did not resolve the member, the level follows the last access label
     * that precedes the member in the class body; a class starts private, a
     * struct and a union start public.</p>
     */
    private static int accessLevel(IASTName name,
                                   IASTNode member,
                                   IASTCompositeTypeSpecifier owner) {
        if (name != null) {
            IBinding binding = name.resolveBinding();
            if (binding instanceof ICPPMember resolved) {
                return resolved.getVisibility();
            }
        }
        int visibility = defaultVisibility(owner);
        int memberOffset = offsetOf(member);
        for (IASTNode child : owner.getChildren()) {
            if (!(child instanceof ICPPASTVisibilityLabel label)) continue;
            int labelOffset = offsetOf(child);
            if (memberOffset < 0 || labelOffset < 0) continue;
            if (labelOffset < memberOffset) visibility = label.getVisibility();
        }
        return visibility;
    }

    /** The access level a class body starts with. */
    private static int defaultVisibility(IASTCompositeTypeSpecifier owner) {
        return owner.getKey() == ICPPASTCompositeTypeSpecifier.k_class
                ? ICPPASTVisibilityLabel.v_private
                : ICPPASTVisibilityLabel.v_public;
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
