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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "single-point-of-exit".
 *
 * <p>Detects: a function with more than one exit point.</p>
 *
 * <p>Every return is a place where the function stops, so a second
 * return means the clean-up that belongs at the end of the function can
 * be skipped on one of the paths. The rule counts the returns of the
 * function body.</p>
 */
public final class SinglePointOfExitChecker extends AbstractStyleCheck {

    public SinglePointOfExitChecker() {
        super("single-point-of-exit", "function with more than one exit point",
              REQUIRED, IASTFunctionDefinition.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTNode body = function.getBody();
        if (body == null) return;
        int returns = 0;
        for (IASTNode candidate : descendants(body)) {
            if (candidate instanceof IASTReturnStatement) returns++;
        }
        if (returns <= 1) return;
        flag(ctx, function, "function has more than one exit point");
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
