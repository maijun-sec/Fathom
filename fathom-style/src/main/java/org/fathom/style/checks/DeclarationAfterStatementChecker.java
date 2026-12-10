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

import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarationStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "declaration-after-statement".
 *
 * <p>Detects: a declaration that follows a statement in the same block.</p>
 *
 * <p>Once a block contains a statement, the declarations that come after it
 * are separated from the declarations that come before it, so the reader
 * has to read the whole block to know which names exist when. Grouping the
 * declarations at the top of the block keeps the scope of the block visible
 * at a glance.</p>
 */
public final class DeclarationAfterStatementChecker extends AbstractStyleCheck {

    public DeclarationAfterStatementChecker() {
        super("declaration-after-statement", "declaration after a statement",
              REQUIRED, IASTCompoundStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompoundStatement block)) return;
        boolean seenStatement = false;
        for (IASTStatement statement : block.getStatements()) {
            if (statement instanceof IASTDeclarationStatement) {
                if (seenStatement) {
                    flag(ctx, statement, "declaration after a statement in the same block");
                }
            } else {
                seenStatement = true;
            }
        }
    }
}
