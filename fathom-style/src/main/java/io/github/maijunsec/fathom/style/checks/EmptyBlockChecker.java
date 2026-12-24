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
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTNullStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "empty-block".
 *
 * <p>Detects: an empty compound statement.</p>
 *
 * <p>An empty block is either a leftover of a removed statement or a
 * placeholder that nobody filled in. Either way it says nothing and costs
 * the reader a step.</p>
 *
 * <p>The catalogue gives the blocks that have a rule of their own to other
 * rules, so this rule leaves them alone: the body of a function
 * (empty-function-body), the body of an else branch (empty-else-branch),
 * the body of a switch (empty-switch) and the body of a catch handler
 * (empty-catch). What is left is the body of an if, the body of a loop,
 * the body of a try block and a block that stands on its own.</p>
 *
 * <p>A block that holds nothing but a stray null statement ({@code {;}}) is
 * reported as well - the parser keeps the stray semicolon as a null
 * statement child.</p>
 */
public final class EmptyBlockChecker extends AbstractStyleCheck {

    public EmptyBlockChecker() {
        super("empty-block", "empty compound statement",
              ADVISORY, IASTCompoundStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCompoundStatement compound)) return;
        if (belongsToAnotherRule(compound)) return;
        if (!isEmpty(compound)) return;
        flag(ctx, compound, "empty block");
    }

    /** True when the block is the body that another rule of the catalogue owns. */
    private static boolean belongsToAnotherRule(IASTCompoundStatement compound) {
        IASTNode parent = compound.getParent();
        if (parent == null) return false;
        if (parent instanceof IASTFunctionDefinition) return true;
        if (parent instanceof IASTIfStatement statement) {
            return statement.getElseClause() == compound;
        }
        if (parent instanceof IASTSwitchStatement statement) {
            return statement.getBody() == compound;
        }
        if (parent instanceof ICPPASTCatchHandler handler) {
            return handler.getCatchBody() == compound;
        }
        return false;
    }

    /** True when the block holds nothing but a stray null statement. */
    private static boolean isEmpty(IASTCompoundStatement compound) {
        IASTNode[] children = compound.getChildren();
        if (children == null || children.length == 0) return true;
        if (children.length != 1) return false;
        return children[0] instanceof IASTNullStatement;
    }
}
