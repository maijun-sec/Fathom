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
import org.eclipse.cdt.core.dom.ast.IASTEnumerationSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "single-method-class".
 *
 * <p>Detects: a class that declares exactly one method, holds no data and
 * inherits from nothing.</p>
 *
 * <p>Such a class is a name with one operation attached. As a free
 * function it would need no type, no header and no object to create, and
 * the caller would not have to know that a class exists. As a class it
 * cannot be used without an object, and every user of the one operation
 * has to create one.</p>
 *
 * <p>A class that holds data, or that derives from another class, is not
 * reported: there the method is one operation among others and the type
 * carries the state it works on.</p>
 */
public final class SingleMethodClassChecker extends AbstractStyleCheck {

    public SingleMethodClassChecker() {
        super("single-method-class", "class that declares only one method",
              ADVISORY, IASTCompositeTypeSpecifier.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompositeTypeSpecifier spec)) return;
        if (spec.getKey() == IASTCompositeTypeSpecifier.k_union) return;
        if (hasBaseClass(spec)) return;
        if (hasDataMember(spec)) return;
        int methods = 0;
        for (IASTFunctionDeclarator declarator : memberFunctions(spec)) {
            String name = functionName(declarator);
            if (name == null || name.isEmpty()) continue;
            if (name.startsWith("~")) continue;
            if (name.equals(className(spec))) continue;
            methods++;
        }
        if (methods != 1) return;
        flag(ctx, spec, "class declares a single method; a free function would do");
    }

    /** Whether the class derives from another class. */
    private static boolean hasBaseClass(IASTCompositeTypeSpecifier spec) {
        if (!(spec instanceof ICPPASTCompositeTypeSpecifier cpp)) return false;
        return cpp.getBaseSpecifiers().length > 0;
    }

    /** Whether the class holds a data member. */
    private static boolean hasDataMember(IASTCompositeTypeSpecifier spec) {
        for (IASTNode child : spec.getChildren()) {
            if (!(child instanceof IASTSimpleDeclaration decl)) continue;
            IASTDeclSpecifier declSpec = decl.getDeclSpecifier();
            if (declSpec == null) continue;
            if (declSpec instanceof IASTCompositeTypeSpecifier) continue;
            if (declSpec instanceof IASTEnumerationSpecifier) continue;
            if (declSpec.getStorageClass() == IASTDeclSpecifier.sc_typedef) continue;
            if (decl.getDeclarators().length == 0) continue;
            boolean function = false;
            for (IASTDeclarator declarator : decl.getDeclarators()) {
                if (declarator instanceof IASTFunctionDeclarator) function = true;
            }
            for (IASTNode kid : decl.getChildren()) {
                if (kid instanceof IASTFunctionDefinition) function = true;
            }
            if (!function) return true;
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

    /** The name of the class. */
    private static String className(IASTCompositeTypeSpecifier spec) {
        IASTName name = spec.getName();
        if (name == null) return "";
        char[] chars = name.toCharArray();
        return chars == null ? "" : new String(chars);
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
