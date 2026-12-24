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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "empty-catch".
 *
 * <p>Detects: a catch handler whose body does nothing.</p>
 *
 * <p>An empty handler swallows the exception without recording it, without
 * reporting it and without recovering: the program carries on as if the
 * failure had not happened. Either the handler does something with the
 * exception, or it should not be there.</p>
 *
 * <p>A handler whose body is a single null statement ({@code catch (X e)
 * {;}}) counts as empty as well - the parser keeps the stray semicolon as a
 * null statement child.</p>
 */
public final class EmptyCatchChecker extends AbstractStyleCheck {

    public EmptyCatchChecker() {
        super("empty-catch", "catch handler with an empty body",
              ADVISORY, ICPPASTCatchHandler.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCatchHandler handler)) return;
        IASTStatement body = handler.getCatchBody();
        if (!(body instanceof IASTCompoundStatement compound)) return;
        if (!isEmpty(compound)) return;
        flag(ctx, handler, "empty catch handler: the exception is discarded");
    }

    /** True when the block holds nothing but a stray null statement. */
    private static boolean isEmpty(IASTCompoundStatement compound) {
        IASTNode[] children = compound.getChildren();
        if (children == null || children.length == 0) return true;
        if (children.length != 1) return false;
        return children[0] instanceof IASTNullStatement;
    }
}
