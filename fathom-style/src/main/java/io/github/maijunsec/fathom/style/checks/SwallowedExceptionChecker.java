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

import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTCatchHandler;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "swallowed-exception".
 *
 * <p>Detects: a catch handler that neither rethrows the exception nor uses
 * the caught exception object.</p>
 *
 * <p>Handling an exception means one of two things: propagating it again, or
 * doing something with it. A handler that does neither turns a failure into
 * a silent success, and the caller never learns that the operation it
 * asked for did not happen.</p>
 *
 * <h2>What counts as handling</h2>
 * <ul>
 *   <li>a {@code throw} in the handler body - the exception is
 *       propagated;</li>
 *   <li>the name of the caught exception appearing as an identifier in the
 *       handler body - the exception is inspected.</li>
 * </ul>
 * <p>A catch-all handler ({@code catch (...)}) has no exception object, so
 * only a rethrow counts as handling it.</p>
 */
public final class SwallowedExceptionChecker extends AbstractStyleCheck {

    public SwallowedExceptionChecker() {
        super("swallowed-exception", "exception caught but neither used nor rethrown",
              REQUIRED, ICPPASTCatchHandler.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTCatchHandler handler)) return;
        IASTNode body = handler.getCatchBody();
        if (body == null) return;
        String parameter = parameterName(handler);
        if (containsThrow(body)) return;
        if (parameter != null && containsIdentifier(body, parameter)) return;
        flag(ctx, handler, "swallowed exception: the handler neither uses nor rethrows it");
    }

    /** The name of the caught exception object, or {@code null}. */
    private static String parameterName(ICPPASTCatchHandler handler) {
        IASTDeclaration declaration = handler.getDeclaration();
        if (!(declaration instanceof IASTSimpleDeclaration simple)) return null;
        for (IASTDeclarator declarator : simple.getDeclarators()) {
            if (declarator == null) continue;
            IASTName name = declarator.getName();
            if (name == null) continue;
            String text = name.getRawSignature();
            if (text != null && !text.isEmpty()) return text;
        }
        return null;
    }

    /** True when the subtree holds a throw expression. */
    private static boolean containsThrow(IASTNode root) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTUnaryExpression unary
                    && unary.getOperator() == IASTUnaryExpression.op_throw) {
                return true;
            }
            push(node, stack);
        }
        return false;
    }

    /** True when the subtree holds an identifier with the given name. */
    private static boolean containsIdentifier(IASTNode root, String name) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTIdExpression id) {
                IASTName idName = id.getName();
                if (idName != null && name.equals(idName.getRawSignature())) {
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
