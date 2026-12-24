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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTTryBlockStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "catch-all-no-rethrow".
 *
 * <p>Detects: a try block whose exception handlers do not include a
 * catch-all handler.</p>
 *
 * <p>A try block that names the exception types it expects and nothing
 * else lets every other exception escape: the exception travels up the
 * stack to a place that does not know what to do with it, and the state
 * the program is in when it arrives is a state nobody planned for. A
 * catch-all handler gives the failure a place to go.</p>
 *
 * <h2>Predicate</h2>
 * <p>The rule is dispatched on the statement, and fires on the try block
 * statement. A try block is reported when it has at least one handler and
 * none of its handlers catches everything: only the ellipsis form
 * {@code catch (...)} is a catch-all handler, because a handler that
 * names a type catches that type and the types derived from it and lets
 * the rest through.</p>
 */
public final class CatchAllNoRethrowChecker extends AbstractStyleCheck {

    public CatchAllNoRethrowChecker() {
        super("catch-all-no-rethrow", "try block without a catch-all handler",
                ADVISORY, IASTStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTTryBlockStatement tryBlock)) return;
        ICPPASTCatchHandler[] handlers = tryBlock.getCatchHandlers();
        if (handlers == null || handlers.length == 0) return;
        for (ICPPASTCatchHandler handler : handlers) {
            if (handler != null && handler.isCatchAll()) return;
        }
        flag(ctx, tryBlock, "try block has no catch-all handler");
    }
}
