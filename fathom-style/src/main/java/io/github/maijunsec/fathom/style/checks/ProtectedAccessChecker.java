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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPBase;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPClassType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPMember;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "protected-access".
 *
 * <p>Detects: a read or write of a protected member from a place that is
 * not inside the class hierarchy that owns the member.</p>
 *
 * <p>A protected member may only be reached from the class that declares it
 * and from the classes derived from it. Everywhere else the access does not
 * compile, and the way it is usually written to make it compile - by
 * adding a public function that forwards to the protected member - pushes
 * the access one level further away from the place where the state is
 * actually used.</p>
 *
 * <p>A friend of the class may reach the member as well, so a friend class
 * is not reported.</p>
 */
public final class ProtectedAccessChecker extends AbstractStyleCheck {

    public ProtectedAccessChecker() {
        super("protected-access",
              "access to a protected member from outside the class hierarchy",
              ADVISORY, IASTFieldReference.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFieldReference ref)) return;
        IASTName name = ref.getFieldName();
        if (name == null) return;
        IBinding binding = name.resolveBinding();
        if (!(binding instanceof ICPPMember member)) return;
        if (member.getVisibility() != ICPPMember.v_protected) return;
        ICPPClassType owner = member.getClassOwner();
        if (owner == null) return;
        IASTCompositeTypeSpecifier context = enclosingType(ref);
        if (context != null && insideHierarchy(context, owner)) return;
        flag(ctx, ref,
                "protected member '" + member.getName() + "' accessed from outside the class hierarchy");
    }

    /** Whether the place of the access is inside the hierarchy of the owner. */
    private static boolean insideHierarchy(IASTCompositeTypeSpecifier context,
                                           ICPPClassType owner) {
        String ownerName = owner.getName();
        if (ownerName == null) return false;
        IASTName contextName = context.getName();
        if (contextName != null) {
            char[] chars = contextName.toCharArray();
            if (chars != null && ownerName.equals(new String(chars))) return true;
        }
        if (derivesFrom(owner, ownerName, new HashSet<>())) return true;
        return isFriend(owner, contextName);
    }

    /** Whether the class derives from the class that owns the member. */
    private static boolean derivesFrom(ICPPClassType type, String ownerName, Set<String> seen) {
        for (ICPPBase base : type.getBases()) {
            IType baseType = base.getBaseClassType();
            if (!(baseType instanceof ICPPClassType baseClass)) continue;
            String baseName = baseClass.getName();
            if (baseName == null) continue;
            if (ownerName.equals(baseName)) return true;
            if (!seen.add(baseName)) continue;
            if (derivesFrom(baseClass, ownerName, seen)) return true;
        }
        return false;
    }

    /** Whether the class is a friend of the class that owns the member. */
    private static boolean isFriend(ICPPClassType owner, IASTName contextName) {
        if (contextName == null) return false;
        char[] chars = contextName.toCharArray();
        if (chars == null) return false;
        String contextNameText = new String(chars);
        for (IBinding friend : owner.getFriends()) {
            if (friend instanceof ICPPClassType friendClass) {
                if (contextNameText.equals(friendClass.getName())) return true;
            }
        }
        return false;
    }

    /** The class or struct the node belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }
}
