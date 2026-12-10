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

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "catch-all-no-rethrow".
 *
 * <p>Detects: a handler that catches everything and does not throw again.</p>
 *
 * <p>A handler that catches every exception and swallows it hides the
 * failure from the rest of the program. The caller cannot tell that
 * something went wrong, and the state the program is in after the handler
 * ran is not the state the caller expected.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue names the compound statement as the node type, but the
 * construct is the handler itself - the compound statement is only the
 * body of a handler, and there is one compound statement for every
 * statement a handler may hold. The rule is therefore dispatched on the
 * catch handler.</p>
 *
 * <p>A handler is a catch-all when it catches the ellipsis or when it
 * catches the standard exception type, named {@code std::exception} or
 * {@code exception}. It is reported when its body contains no throw.</p>
 */
public final class CatchAllNoRethrowChecker extends AbstractStyleCheck {

    /** The name of the standard exception type, without its qualifier. */
    private static final String EXCEPTION = "exception";

    public CatchAllNoRethrowChecker() {
        super("catch-all-no-rethrow", "catch-all handler that does not rethrow",
                ADVISORY, ICPPASTCatchHandler.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCatchHandler handler)) return;
        if (!isCatchAll(handler)) return;
        IASTStatement body = handler.getCatchBody();
        if (body == null) return;
        if (containsThrow(body)) return;
        flag(ctx, handler, "catch-all handler does not rethrow");
    }

    /** Whether the handler catches every exception. */
    private static boolean isCatchAll(ICPPASTCatchHandler handler) {
        if (handler.isCatchAll()) return true;
        IASTDeclaration decl = handler.getDeclaration();
        if (!(decl instanceof IASTSimpleDeclaration sd)) return false;
        if (sd.getDeclSpecifier() == null) return false;
        String raw = sd.getDeclSpecifier().getRawSignature();
        if (raw == null) return false;
        raw = raw.replaceAll("\\bconst\\b", " ").replaceAll("\\s+", " ").trim();
        int colon = raw.lastIndexOf("::");
        if (colon >= 0) raw = raw.substring(colon + 2).trim();
        return EXCEPTION.equals(raw);
    }

    /** Whether a subtree contains a throw. */
    private static boolean containsThrow(IASTNode node) {
        if (node instanceof IASTUnaryExpression expr
                && expr.getOperator() == IASTUnaryExpression.op_throw) {
            return true;
        }
        for (IASTNode kid : node.getChildren()) {
            if (kid == null) continue;
            if (containsThrow(kid)) return true;
        }
        return false;
    }
}
