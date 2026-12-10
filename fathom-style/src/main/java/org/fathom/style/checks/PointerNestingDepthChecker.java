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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPointerOperator;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "pointer-nesting-depth".
 *
 * <p>Detects: a type with more than two levels of pointer indirection.</p>
 *
 * <p>Three levels of indirection are already hard to read, and a fourth
 * level makes the declaration of the pointee impossible to see from the
 * declaration itself. A level of indirection is better expressed by a
 * named type.</p>
 */
public final class PointerNestingDepthChecker extends AbstractStyleCheck {

    /** The number of pointer levels that are still acceptable. */
    private static final int MAX_DEPTH = 2;

    public PointerNestingDepthChecker() {
        super("pointer-nesting-depth", "pointer indirection deeper than two levels",
              REQUIRED, IASTTypeId.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTTypeId typeId)) return;
        int depth = pointerDepth(typeId.getAbstractDeclarator());
        if (depth <= MAX_DEPTH) return;
        flag(ctx, node, "pointer indirection depth " + depth
                + " exceeds " + MAX_DEPTH + " levels");
    }

    /**
     * The number of pointer operators in a declarator chain.
     *
     * <p>The chain is walked from the outside in, so the pointer operators
     * of every level are counted.</p>
     */
    private static int pointerDepth(IASTDeclarator declarator) {
        int depth = 0;
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            depth += current.getPointerOperators().length;
            if (current instanceof IASTPointerOperator) depth++;
        }
        return depth;
    }
}
