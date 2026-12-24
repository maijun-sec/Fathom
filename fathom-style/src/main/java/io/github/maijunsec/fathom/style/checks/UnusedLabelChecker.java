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

import java.util.ArrayDeque;
import java.util.Deque;

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTGotoStatement;
import org.eclipse.cdt.core.dom.ast.IASTLabelStatement;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unused-label".
 *
 * <p>Detects: a label that no {@code goto} in the same function
 * targets.</p>
 *
 * <p>A label that nothing jumps to is dead code: it survives a refactoring
 * that removed the jump, and it invites the reader to look for a jump that
 * is not there.</p>
 */
public final class UnusedLabelChecker extends AbstractStyleCheck {

    public UnusedLabelChecker() {
        super("unused-label", "label that is never jumped to",
              ADVISORY, IASTLabelStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLabelStatement label)) return;
        IASTName name = label.getName();
        if (name == null) return;
        String target = name.getRawSignature();
        if (target == null || target.isEmpty()) return;
        IASTFunctionDefinition function = enclosingFunction(label);
        if (function == null) return;
        if (isTargeted(function, target)) return;
        flag(ctx, label, "unused label: " + target);
    }

    /** The nearest enclosing function definition, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) return fn;
        }
        return null;
    }

    /** True when a goto in the function targets the label. */
    private static boolean isTargeted(IASTFunctionDefinition function, String target) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(function.getBody(), stack);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTGotoStatement jump) {
                IASTName name = jump.getName();
                if (name != null && target.equals(name.getRawSignature())) {
                    return true;
                }
                continue;
            }
            push(node, stack);
        }
        return false;
    }

    /** Push the children of a node onto the work stack. */
    private static void push(IASTNode node, Deque<IASTNode> stack) {
        if (node == null) return;
        IASTNode[] children;
        try {
            children = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (children == null) return;
        for (IASTNode child : children) {
            if (child != null) stack.push(child);
        }
    }
}
