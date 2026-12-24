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
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "default-ctor-in-dtor".
 *
 * <p>Detects: a destructor that default-constructs an object of its own
 * class.</p>
 *
 * <p>The default constructor of the class runs while the class is being
 * destroyed, so the object that is being torn down is built again inside
 * its own destructor. Everything the constructor acquires is acquired again
 * and released again immediately, and a constructor that can throw turns
 * the destructor into a second source of exceptions during an unwind.</p>
 */
public final class DefaultCtorInDtorChecker extends AbstractStyleCheck {

    public DefaultCtorInDtorChecker() {
        super("default-ctor-in-dtor", "default constructor called from a destructor",
              ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        IASTCompositeTypeSpecifier owner = enclosingType(fn);
        if (owner == null) return;
        String name = functionName(fn);
        if (name == null || !name.startsWith("~")) return;
        IASTStatement body = fn.getBody();
        if (body == null) return;
        if (!defaultConstructsOwner(body, className(owner))) return;
        flag(ctx, fn, "destructor default-constructs an object of its own class");
    }

    /** Whether the subtree declares an object of the class type. */
    private static boolean defaultConstructsOwner(IASTNode node, String className) {
        if (className.isEmpty()) return false;
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTDeclarationStatement statement) {
                IASTDeclaration declaration = statement.getDeclaration();
                if (declaration instanceof IASTSimpleDeclaration simple) {
                    IASTDeclSpecifier spec = simple.getDeclSpecifier();
                    if (spec != null
                            && className.equals(spec.getRawSignature().trim())) {
                        return true;
                    }
                }
            }
            if (defaultConstructsOwner(child, className)) return true;
        }
        return false;
    }

    /** The class or struct the function belongs to. */
    private static IASTCompositeTypeSpecifier enclosingType(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) return spec;
        }
        return null;
    }

    /** The name of the class. */
    private static String className(IASTCompositeTypeSpecifier spec) {
        IASTName name = spec.getName();
        if (name == null) return "";
        char[] chars = name.toCharArray();
        return chars == null ? "" : new String(chars);
    }

    /** The name of a function, without the class qualifier. */
    private static String functionName(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null) return null;
        ICPPASTOperatorName op = findOperatorName(fn.getDeclarator());
        if (op != null) {
            char[] chars = op.toCharArray();
            return chars == null ? "" : new String(chars);
        }
        IASTName name = fn.getDeclarator().getName();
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
