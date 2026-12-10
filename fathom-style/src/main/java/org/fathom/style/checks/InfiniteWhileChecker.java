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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "infinite-while".
 *
 * <p>Detects: a while statement whose condition is always true and whose
 * body never leaves the loop.</p>
 *
 * <p>The condition has to be a literal true for the rule to fire: a
 * condition that is a variable is not known to be constant. The body must
 * not contain a break that belongs to this loop, and it must not contain a
 * return, so that the loop really has no way out.</p>
 */
public final class InfiniteWhileChecker extends AbstractStyleCheck {

    public InfiniteWhileChecker() {
        super("infinite-while", "while loop whose condition is always true",
              REQUIRED, IASTWhileStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTWhileStatement stmt)) return;
        if (!isAlwaysTrue(stmt.getCondition())) return;
        IASTStatement body = stmt.getBody();
        if (body == null) return;
        if (breaksThisLoop(body, stmt)) return;
        if (containsReturn(body)) return;
        flag(ctx, stmt, "while loop with an always true condition and no way out");
    }

    /** True when the condition is the literal true or a non zero number. */
    private static boolean isAlwaysTrue(IASTExpression condition) {
        if (!(condition instanceof IASTLiteralExpression literal)) return false;
        String text = literal.getRawSignature();
        if (text == null) return false;
        text = text.trim();
        if ("true".equals(text)) return true;
        try {
            return Double.parseDouble(text) != 0.0d;
        } catch (NumberFormatException ex) {
            return false;
        }
    }

    /** True when a break inside the body leaves this loop. */
    private static boolean breaksThisLoop(IASTStatement body, IASTWhileStatement loop) {
        for (IASTNode node : descendants(body)) {
            if (!(node instanceof IASTBreakStatement brk)) continue;
            if (belongsTo(brk, loop)) return true;
        }
        return false;
    }

    /** True when the break leaves the given loop rather than a nested one. */
    private static boolean belongsTo(IASTBreakStatement brk, IASTWhileStatement loop) {
        for (IASTNode parent = brk.getParent(); parent != null; parent = parent.getParent()) {
            if (parent == loop) return true;
            if (parent instanceof IASTForStatement
                    || parent instanceof IASTWhileStatement
                    || parent instanceof IASTDoStatement
                    || parent instanceof IASTSwitchStatement
                    || parent instanceof ICPPASTRangeBasedForStatement) {
                return false;
            }
        }
        return false;
    }

    /** True when the body contains a return statement. */
    private static boolean containsReturn(IASTStatement body) {
        for (IASTNode node : descendants(body)) {
            if (node instanceof IASTReturnStatement) return true;
        }
        return false;
    }

    /** Every node of the subtree, the node itself included. */
    private static List<IASTNode> descendants(IASTNode root) {
        List<IASTNode> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(IASTNode node, List<IASTNode> out) {
        if (node == null) return;
        out.add(node);
        for (IASTNode kid : node.getChildren()) {
            collect(kid, out);
        }
    }
}
