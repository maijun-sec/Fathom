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
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "goto-into-block".
 *
 * <p>Detects: a goto that jumps into a block.</p>
 *
 * <p>A jump into a block skips the declarations that the block opens
 * with, so the code at the target runs on variables that were never
 * initialised. The rule compares the block the goto stands in with the
 * block the label stands in.</p>
 */
public final class GotoIntoBlockChecker extends AbstractStyleCheck {

    public GotoIntoBlockChecker() {
        super("goto-into-block", "goto that jumps into a block",
              REQUIRED, IASTGotoStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTGotoStatement stmt)) return;
        IASTName name = stmt.getName();
        if (name == null) return;
        IASTNode function = StyleContext.enclosingFunction(stmt);
        if (function == null) return;
        IASTLabelStatement label = findLabel(function, identifierOf(name));
        if (label == null) return;
        IASTNode gotoBlock = enclosingBlock(stmt);
        IASTNode labelBlock = enclosingBlock(label);
        if (gotoBlock == null || labelBlock == null) return;
        if (gotoBlock == labelBlock) return;
        flag(ctx, stmt, "goto jumps into a block");
    }

    /** The label statement with the given identifier, or null. */
    private static IASTLabelStatement findLabel(IASTNode scope, String identifier) {
        if (scope == null || identifier.isEmpty()) return null;
        if (scope instanceof IASTLabelStatement label) {
            IASTName name = label.getName();
            if (name != null && identifier.equals(identifierOf(name))) return label;
        }
        for (IASTNode kid : scope.getChildren()) {
            IASTLabelStatement found = findLabel(kid, identifier);
            if (found != null) return found;
        }
        return null;
    }

    /** The block the node stands in, or null. */
    private static IASTNode enclosingBlock(IASTNode node) {
        for (IASTNode parent = node.getParent(); parent != null; parent = parent.getParent()) {
            if (parent instanceof IASTCompoundStatement) return parent;
        }
        return null;
    }

    /** The identifier of a name. */
    private static String identifierOf(IASTName name) {
        char[] id = name.getSimpleID();
        if (id != null && id.length > 0) return new String(id);
        String text = name.toString();
        return text == null ? "" : text;
    }
}
