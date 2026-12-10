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
package org.fathom.style.checks;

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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dtor-union-like".
 *
 * <p>Detects: a destructor declared in a union-like class, that is in a
 * union or in a class that holds a union member.</p>
 *
 * <p>The members of a union share one storage location, so at any moment
 * only one of them holds a value. A destructor of a union therefore runs
 * against a member that may not be the one that was written: the destructor
 * of the union can destroy the wrong object, or destroy an object that was
 * never constructed. The same holds for a class that wraps a union, because
 * the wrapper cannot know which member of it is alive.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 12.3.1 asks for: the
 * {@code union} keyword should not be used.</p>
 */
public final class DtorUnionLikeChecker extends AbstractStyleCheck {

    public DtorUnionLikeChecker() {
        super("dtor-union-like", "destructor in a union-like class",
              REQUIRED, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        boolean hasDestructor = false;
        for (IASTFunctionDeclarator declarator : memberFunctions(spec)) {
            String name = functionName(declarator);
            if (name != null && name.startsWith("~")) {
                hasDestructor = true;
                break;
            }
        }
        if (!hasDestructor) return;
        if (!isUnionLike(spec)) return;
        flag(ctx, spec, "destructor in a union-like class");
    }

    /** Whether the class is a union or holds a union member. */
    private static boolean isUnionLike(IASTCompositeTypeSpecifier spec) {
        if (spec.getKey() == IASTCompositeTypeSpecifier.k_union) return true;
        for (IASTNode child : spec.getChildren()) {
            if (!(child instanceof IASTSimpleDeclaration decl)) continue;
            IASTDeclSpecifier declSpec = decl.getDeclSpecifier();
            if (declSpec instanceof IASTCompositeTypeSpecifier member
                    && member.getKey() == IASTCompositeTypeSpecifier.k_union) {
                return true;
            }
        }
        return false;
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
