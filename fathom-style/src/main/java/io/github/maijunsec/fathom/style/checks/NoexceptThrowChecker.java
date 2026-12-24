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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "noexcept-throw".
 *
 * <p>Detects: a function declared {@code noexcept} whose body throws.</p>
 *
 * <p>A {@code noexcept} function is the caller's promise that the call will
 * not throw: the caller may therefore skip the machinery that deals with
 * exceptions, and a function that was declared {@code noexcept(false)} - or
 * one that was never given an exception specification at all - is the shape
 * that promise is made with. When such a function does throw, the exception
 * cannot leave the function, so the runtime terminates the program instead
 * of unwinding. The caller does not get the chance to handle the failure;
 * the program simply stops.</p>
 *
 * <p>The promise is only as good as the code behind it, so a function that
 * throws while it claims not to has to say so: either the exception
 * specification is wrong, or the throw is wrong.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 18.5.1 asks for: a noexcept
 * function should not attempt to propagate an exception to the calling
 * function.</p>
 *
 * <h2>Overlap with the other throw rules</h2>
 * <p>The catalogue also holds {@code throw-from-ctor}, {@code throw-from-dtor}
 * and {@code throw-from-swap}, which report the throw statement itself, and
 * {@code throwing-dtor}, which reports a destructor that can throw. A
 * noexcept constructor, destructor or swap function is therefore reported
 * more than once: once for the shape of the function it sits in and once for
 * the promise it breaks. The two are different defects and a caller acts on
 * them differently, so both are reported.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition, because the finding
 * is about the function: the exception specification lives on the
 * declarator, and the throw is somewhere in the body.</p>
 */
public final class NoexceptThrowChecker extends AbstractStyleCheck {

    public NoexceptThrowChecker() {
        super("noexcept-throw", "noexcept function that throws",
              ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (!isNoexcept(fn)) return;
        IASTStatement body = fn.getBody();
        if (body == null) return;
        if (!containsThrow(body)) return;
        flag(ctx, fn, "noexcept function throws: the exception cannot leave "
                + "the function, so the program terminates");
    }

    /**
     * Whether a function definition carries an explicit noexcept specification.
     *
     * <p>{@code noexcept(false)} is a promise that the function may throw, so
     * it is not a noexcept specification. A function without any exception
     * specification is not covered either: the rule is about the promise that
     * is written down.</p>
     */
    private static boolean isNoexcept(IASTFunctionDefinition fn) {
        IASTDeclarator declarator = fn.getDeclarator();
        if (!(declarator instanceof ICPPASTFunctionDeclarator cpp)) return false;
        IASTExpression spec = cpp.getNoexceptExpression();
        if (spec == null) return false;
        String raw = spec.getRawSignature();
        return raw == null || !raw.trim().equals("false");
    }

    /** Whether the subtree holds a throw expression. */
    private static boolean containsThrow(IASTNode node) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTUnaryExpression unary
                    && unary.getOperator() == IASTUnaryExpression.op_throw) {
                return true;
            }
            if (containsThrow(child)) return true;
        }
        return false;
    }
}
