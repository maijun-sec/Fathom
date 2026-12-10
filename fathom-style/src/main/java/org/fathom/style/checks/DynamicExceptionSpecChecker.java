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

import java.util.regex.Pattern;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "dynamic-exception-spec".
 *
 * <p>Detects: a function that carries a dynamic exception specification, as
 * in {@code void f() throw(std::bad_alloc)}.</p>
 *
 * <p>Covers MISRA C++:2023 rule 18.4.1 (Required).</p>
 *
 * <h2>Scope</h2>
 *
 * <p>A dynamic exception specification promises that the function throws
 * nothing but the listed types, and the compiler checks the calls against
 * that promise. The construct was removed from the language in C++17,
 * because the promise could not be kept: a function that calls through a
 * function pointer could throw anything.</p>
 */
public final class DynamicExceptionSpecChecker extends AbstractStyleCheck {

    /** The {@code throw(...)} part of a function declarator. */
    private static final Pattern THROW_SPEC =
            Pattern.compile("\\)\\s*throw\\s*\\(");

    public DynamicExceptionSpecChecker() {
        super("dynamic-exception-spec", "function uses a dynamic exception specification",
                REQUIRED, IASTFunctionDefinition.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTSimpleDeclaration sd) {
            // A definition is a simple declaration as well; it is reported
            // through the function definition visit.
            if (holdsDefinition(sd)) return;
            for (IASTDeclarator d : sd.getDeclarators()) {
                if (!hasThrowSpecification(d)) continue;
                flag(ctx, d, "function uses a dynamic exception specification");
            }
            return;
        }
        if (node instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition fn) {
            if (!hasThrowSpecification(fn.getDeclarator())) return;
            flag(ctx, fn, "function uses a dynamic exception specification");
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether a declaration holds a function definition. */
    private static boolean holdsDefinition(IASTSimpleDeclaration sd) {
        for (IASTNode child : sd.getChildren()) {
            if (child instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition) {
                return true;
            }
        }
        return false;
    }

    /** Whether a declarator carries a dynamic exception specification. */
    private static boolean hasThrowSpecification(IASTDeclarator declarator) {
        if (!(declarator instanceof IASTFunctionDeclarator fd)) return false;
        String raw = fd.getRawSignature();
        if (raw == null) return false;
        return THROW_SPEC.matcher(raw).find();
    }
}
