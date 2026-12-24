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

import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "new-in-loop".
 *
 * <p>Detects: an allocation inside the body of a loop.</p>
 *
 * <p>Each iteration allocates again, so the memory of the previous iteration
 * is only released when the loop ends or when the pointer is overwritten.
 * The allocation belongs outside the loop, where one object serves every
 * iteration.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue lists the allocation and the two loop statements as the
 * node types; the rule is dispatched on the allocation and inspects the
 * loops that enclose it, which also covers the do-while loop.</p>
 *
 * <p>An allocation is reported when one of the loops that enclose it has the
 * allocation in its body - not in its condition and not in the header of a
 * for statement. An allocation inside nested loops is reported once, at the
 * allocation itself.</p>
 */
public final class NewInLoopChecker extends AbstractStyleCheck {

    public NewInLoopChecker() {
        super("new-in-loop", "allocation inside a loop",
                ADVISORY, ICPPASTNewExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTNewExpression alloc)) return;
        for (IASTNode cur = alloc.getParent(); cur != null; cur = cur.getParent()) {
            IASTStatement body = bodyOf(cur);
            if (body != null && contains(body, alloc)) {
                flag(ctx, alloc, "allocation inside a loop");
                return;
            }
            if (cur instanceof org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition) return;
        }
    }

    /** The body of a loop statement, or {@code null} for anything else. */
    private static IASTStatement bodyOf(IASTNode node) {
        if (node instanceof IASTForStatement loop) return loop.getBody();
        if (node instanceof IASTWhileStatement loop) return loop.getBody();
        if (node instanceof IASTDoStatement loop) return loop.getBody();
        return null;
    }

    /** Whether a node lies in the subtree of another node. */
    private static boolean contains(IASTNode container, IASTNode node) {
        try {
            return container.contains(node);
        } catch (RuntimeException ex) {
            return false;
        }
    }
}
