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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.ICompositeType;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dynamic-exception-spec".
 *
 * <p>Detects: an exception-unfriendly function that is not declared
 * {@code noexcept}, as in {@code void swap(S& other);}.</p>
 *
 * <p>Covers MISRA C++:2023 rule 18.4.1 (Required).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>A function is exception-unfriendly when it belongs to one of the
 * function kinds that are not supposed to throw: the swap of a class type
 * and the hash of a class type. Such a function has to say so with
 * {@code noexcept}, because a caller that relies on the promise has no
 * other way to learn that the call cannot throw.</p>
 *
 * <p>Whether a function can throw is not a fact the syntax tree carries -
 * it depends on what the function calls - so the rule decides the kinds
 * the standard names, by the name of the function and by the class type it
 * works on. A function of any other name is left alone, and so is a
 * function that throws itself: such a function cannot be marked
 * {@code noexcept} without turning the exception into a call to
 * {@code terminate}, so the defect there is the throw and not the missing
 * specification. A {@code noexcept(false)} denies the promise the clause
 * asks for, so it is reported.</p>
 */
public final class DynamicExceptionSpecChecker extends AbstractStyleCheck {

    /** The names of the function kinds that are exception-unfriendly. */
    private static final Set<String> EXCEPTION_UNFRIENDLY = Set.of("swap", "hash");

    public DynamicExceptionSpecChecker() {
        super("dynamic-exception-spec", "exception-unfriendly function is not noexcept",
                REQUIRED, IASTFunctionDefinition.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), fn, ctx);
            return;
        }
        if (!(node instanceof IASTSimpleDeclaration sd)) return;
        // A definition is a simple declaration as well; it is reported
        // through the function definition visit.
        if (holdsDefinition(sd)) return;
        for (IASTDeclarator d : sd.getDeclarators()) {
            check(d, sd, ctx);
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Checks one function declaration. */
    private void check(IASTDeclarator declarator, IASTNode owner, StyleContext ctx) {
        if (!(declarator instanceof IASTFunctionDeclarator fn)) return;
        if (!isExceptionUnfriendly(fn)) return;
        if (isNoexcept(fn)) return;
        if (throwsItself(owner)) return;
        flag(ctx, fn, "exception-unfriendly function '" + nameOf(fn)
                + "' is not declared noexcept");
    }

    /** Whether a declaration holds a function definition. */
    private static boolean holdsDefinition(IASTSimpleDeclaration sd) {
        for (IASTNode child : sd.getChildren()) {
            if (child instanceof IASTFunctionDefinition) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the function belongs to one of the exception-unfriendly
     * function kinds.
     *
     * <p>The name has to be one of the standard names, and the function has
     * to work on a class type: the swap of two integers is not the swap of a
     * class type and is not exception-unfriendly.</p>
     */
    private static boolean isExceptionUnfriendly(IASTFunctionDeclarator fn) {
        IASTName name = fn.getName();
        if (name == null) return false;
        String raw = name.getRawSignature();
        if (raw == null) return false;
        if (!EXCEPTION_UNFRIENDLY.contains(raw.trim())) return false;
        return hasClassParameter(fn);
    }

    /** Whether one of the parameters has a class type. */
    private static boolean hasClassParameter(IASTFunctionDeclarator fn) {
        if (!(fn instanceof IASTStandardFunctionDeclarator std)) return false;
        for (IASTParameterDeclaration parameter : std.getParameters()) {
            if (!(parameter.getDeclSpecifier() instanceof IASTNamedTypeSpecifier named)) {
                continue;
            }
            IASTName name = named.getName();
            if (name == null) continue;
            if (name.resolveBinding() instanceof ICompositeType) return true;
        }
        return false;
    }

    /**
     * Whether the declarator carries a noexcept specification that holds.
     *
     * <p>{@code noexcept(false)} denies the promise the clause asks for, so
     * it does not count as a noexcept specification.</p>
     */
    private static boolean isNoexcept(IASTFunctionDeclarator fn) {
        if (!(fn instanceof ICPPASTFunctionDeclarator cpp)) return false;
        if (cpp.getNoexceptExpression() == null) return false;
        String raw = cpp.getNoexceptExpression().getRawSignature();
        return raw == null || !raw.trim().equals("false");
    }

    /** Whether the function body holds a throw expression. */
    private static boolean throwsItself(IASTNode owner) {
        if (!(owner instanceof IASTFunctionDefinition fn)) return false;
        return containsThrow(fn.getBody());
    }

    /** Whether a subtree holds a throw expression. */
    private static boolean containsThrow(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTUnaryExpression expr
                && expr.getOperator() == IASTUnaryExpression.op_throw) {
            return true;
        }
        for (IASTNode child : node.getChildren()) {
            if (containsThrow(child)) return true;
        }
        return false;
    }

    /** The printed name of the function. */
    private static String nameOf(IASTFunctionDeclarator fn) {
        IASTName name = fn.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        return raw == null ? "" : raw.trim();
    }
}
