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

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "deep-nesting".
 *
 * <p>Detects: a compound statement that is nested too deeply.</p>
 *
 * <p>The depth of a block is the number of blocks that enclose it, plus
 * one for itself, so the body of a function has the depth one. A block at
 * the depth six or deeper is reported: past that point the indentation
 * carries more meaning than the structure does, and the reader has to
 * unfold the code in their head to see what belongs to what.</p>
 */
public final class DeepNestingChecker extends AbstractStyleCheck {

    /** The deepest nesting that is still easy to read. */
    private static final int MAX_DEPTH = 5;

    public DeepNestingChecker() {
        super("deep-nesting", "statement nested too deeply",
              ADVISORY, IASTCompoundStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompoundStatement compound)) return;
        int depth = depth(compound);
        if (depth <= MAX_DEPTH) return;
        flag(ctx, compound, "block nested " + depth + " levels deep");
    }

    /** The number of blocks that enclose this one, plus one. */
    private static int depth(IASTCompoundStatement compound) {
        int depth = 1;
        for (IASTNode cur = compound.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement) depth++;
        }
        return depth;
    }
}
