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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTDoStatement;
import org.eclipse.cdt.core.dom.ast.IASTForStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "multiple-break-in-loop".
 *
 * <p>Detects: a loop with more than one break.</p>
 *
 * <p>Every break of a loop is an exit of that loop, so a second break
 * means the loop has two endings and the reader has to work out which
 * one applies. A break inside a nested loop or a nested switch belongs
 * to that construct and is not counted.</p>
 */
public final class MultipleBreakInLoopChecker extends AbstractStyleCheck {

    public MultipleBreakInLoopChecker() {
        super("multiple-break-in-loop", "loop with more than one break",
              REQUIRED, IASTForStatement.class, IASTWhileStatement.class, IASTDoStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        int breaks = 0;
        for (IASTNode candidate : descendants(node)) {
            if (!(candidate instanceof IASTBreakStatement brk)) continue;
            if (!belongsTo(brk, node)) continue;
            breaks++;
        }
        if (breaks <= 1) return;
        flag(ctx, node, "loop has more than one break");
    }

    /** True when the break leaves the given loop. */
    private static boolean belongsTo(IASTBreakStatement brk, IASTNode loop) {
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
