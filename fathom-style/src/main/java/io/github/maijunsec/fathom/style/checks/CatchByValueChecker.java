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

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "catch-by-value".
 *
 * <p>Detects: an exception that is caught by value.</p>
 *
 * <p>Catching by value copies the exception object, and the copy is
 * sliced: the handler sees the static type of the exception, so the parts
 * of the exception a derived class added are cut off. It also costs a copy
 * of an object that the language offers to catch by reference.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue names the compound statement as the node type, but the
 * construct is the handler itself - the compound statement is only the
 * body of a handler, and there is one compound statement for every
 * statement a handler may hold. The rule is therefore dispatched on the
 * catch handler.</p>
 *
 * <p>A handler is reported when it declares the exception by value. A
 * handler that catches a pointer, a reference, or the ellipsis does not
 * declare a type at all and is not reported.</p>
 */
public final class CatchByValueChecker extends AbstractStyleCheck {

    public CatchByValueChecker() {
        super("catch-by-value", "exception caught by value",
                ADVISORY, ICPPASTCatchHandler.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCatchHandler handler)) return;
        IASTDeclaration decl = handler.getDeclaration();
        if (!(decl instanceof IASTSimpleDeclaration sd)) return;
        IASTDeclarator[] declarators = sd.getDeclarators();
        if (declarators == null || declarators.length == 0) return;
        IASTDeclarator declarator = declarators[0];
        if (declarator == null) return;
        String raw = declarator.getRawSignature();
        if (raw == null) return;
        raw = raw.trim();
        if (raw.startsWith("*")) return;      // caught by pointer
        if (raw.startsWith("&")) return;      // caught by reference
        flag(ctx, handler, "exception caught by value");
    }
}
