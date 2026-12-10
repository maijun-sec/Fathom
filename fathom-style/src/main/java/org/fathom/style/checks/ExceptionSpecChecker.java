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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionDeclarator;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "exception-spec".
 *
 * <p>Detects: a function that carries a dynamic exception specification
 * ({@code throw(int, char)}).</p>
 *
 * <p>The dynamic exception specification was removed from the language: it
 * promised a set of exceptions that a function may throw, a promise no
 * compiler checks. Code that still uses it reads as if it were a contract
 * that nothing enforces.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the function definition and on the function
 * declarator, because the specification is often only declared. It fires
 * when the function declarator carries at least one exception specification
 * type id, or when the declarator's printed form contains a {@code throw(}
 * clause - the latter covers the empty form {@code throw()}, which the type
 * id list does not record. A {@code noexcept} specification is not a dynamic
 * exception specification and is not reported.</p>
 */
public final class ExceptionSpecChecker extends AbstractStyleCheck {

    /**
     * The printed form of a dynamic exception specification.
     *
     * <p>The word has to stand on its own: the name of a function such as
     * {@code no_throw} ends in the same letters and must not be mistaken for
     * a specification.</p>
     */
    private static final Pattern THROW_CLAUSE = Pattern.compile("(?<![\\w])throw\\s*\\(");

    public ExceptionSpecChecker() {
        super("exception-spec", "dynamic exception specification",
                ADVISORY, IASTFunctionDefinition.class, IASTFunctionDeclarator.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionDefinition fn) {
            check(fn.getDeclarator(), ctx);
            return;
        }
        if (node instanceof IASTFunctionDeclarator decl) {
            // A declarator that belongs to a definition is visited as well;
            // only a declarator that stands on its own is a declaration.
            if (!(decl.getParent() instanceof IASTSimpleDeclaration)) return;
            check(decl, ctx);
        }
    }

    /** Checks one function declaration. */
    private void check(IASTFunctionDeclarator decl, StyleContext ctx) {
        if (decl == null) return;
        if (declaredTypes(decl) > 0) {
            flag(ctx, decl, "dynamic exception specification on '" + nameOf(decl) + "'");
            return;
        }
        String raw = decl.getRawSignature();
        if (raw != null && THROW_CLAUSE.matcher(raw).find()) {
            flag(ctx, decl, "dynamic exception specification on '" + nameOf(decl) + "'");
        }
    }

    /** The number of exception specification type ids the declarator carries. */
    private static int declaredTypes(IASTFunctionDeclarator decl) {
        if (!(decl instanceof ICPPASTFunctionDeclarator cpp)) return 0;
        IASTTypeId[] types = cpp.getExceptionSpecification();
        return types == null ? 0 : types.length;
    }

    /** The printed name of the function. */
    private static String nameOf(IASTFunctionDeclarator decl) {
        IASTName name = decl.getName();
        if (name == null) return "";
        String raw = name.getRawSignature();
        return raw == null ? "" : raw.trim();
    }
}
