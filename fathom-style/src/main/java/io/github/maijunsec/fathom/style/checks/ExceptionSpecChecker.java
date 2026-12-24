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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "exception-spec".
 *
 * <p>Detects: a swap function that cannot throw and is not declared
 * {@code noexcept}.</p>
 *
 * <p>The swap idiom is how a class exchanges its state with another
 * object of the same type, and the standard library depends on it: the
 * container operations swap through the member function of the element
 * type, and they are only exception safe when that function cannot
 * throw. A swap that cannot throw says so with {@code noexcept}, and the
 * compiler can then rely on it.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because the function is often only declared. It fires when
 * the function is named {@code swap}, its declarator carries no
 * {@code noexcept} specification, and its body holds no throw expression.
 * A swap that throws cannot be marked {@code noexcept} - that would turn
 * the exception into a call to {@code terminate} - so it is not this
 * rule's business.</p>
 */
public final class ExceptionSpecChecker extends AbstractStyleCheck {

    /** The name of the swap function of the swap idiom. */
    private static final String SWAP = "swap";

    public ExceptionSpecChecker() {
        super("exception-spec", "swap function that is not noexcept",
                REQUIRED, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), fn, ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration sd)) return;
            check(decl, sd, ctx);
        }
    }

    /** Checks one function declaration. */
    private void check(IASTFunctionDeclarator decl, IASTNode owner, StyleContext ctx) {
        if (decl == null) return;
        if (!SWAP.equals(nameOf(decl))) return;
        if (isNoexcept(decl)) return;
        if (throwsItself(owner)) return;
        flag(ctx, decl, "swap function is not declared noexcept");
    }

    /** Whether the declarator carries a noexcept specification. */
    private static boolean isNoexcept(IASTFunctionDeclarator decl) {
        if (!(decl instanceof ICPPASTFunctionDeclarator cpp)) return false;
        if (cpp.getNoexceptExpression() == null) return false;
        String raw = cpp.getNoexceptExpression().getRawSignature();
        // "noexcept(false)" is an explicit promise that the function throws.
        return raw == null || !raw.trim().equals("false");
    }

    /** Whether the function body holds a throw expression. */
    private static boolean throwsItself(IASTNode owner) {
        if (owner instanceof IASTFunctionDefinition fn) {
            return containsThrow(fn.getBody());
        }
        return false;
    }

    /** Whether a subtree contains a throw expression. */
    private static boolean containsThrow(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTUnaryExpression expr
                && expr.getOperator() == IASTUnaryExpression.op_throw) {
            return true;
        }
        for (IASTNode kid : node.getChildren()) {
            if (containsThrow(kid)) return true;
        }
        return false;
    }

    /** The printed name of the function, without the class qualifier. */
    private static String nameOf(IASTFunctionDeclarator decl) {
        IASTName name = decl.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int colon = raw.lastIndexOf("::");
        return colon < 0 ? raw : raw.substring(colon + 2).trim();
    }
}
