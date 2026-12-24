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

import org.eclipse.cdt.core.dom.ast.IASTArrayDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclSpecifier;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cin-unbounded".
 *
 * <p>Detects: an extraction from a stream into a character array whose width
 * was never capped.</p>
 *
 * <p>{@code std::cin >> buffer} reads a whitespace delimited word into the
 * array without any limit, so a long word overflows it. The portable fix is
 * {@code std::cin.width(N);} before the extraction, which caps the field
 * width at N characters.</p>
 *
 * <p>The rule fires on an extraction into a character array - the array has
 * to be a local {@code char} array, which is the shape that overflows. A
 * width call on the same stream earlier in the same block lifts the
 * finding: the field width applies to the next extraction.</p>
 */
public final class CinUnboundedChecker extends AbstractStyleCheck {

    public CinUnboundedChecker() {
        super("cin-unbounded", "unbounded extraction from a stream",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_shiftRight) return;
        IASTExpression stream = binary.getOperand1();
        IASTExpression target = binary.getOperand2();
        if (!(stream instanceof IASTIdExpression streamId)) return;
        if (!(target instanceof IASTIdExpression targetId)) return;
        String streamName = name(streamId);
        if (streamName == null || !isStream(streamName)) return;
        String variable = name(targetId);
        if (variable == null || variable.isEmpty()) return;
        if (!isCharArray(binary, variable)) return;
        if (hasWidthBefore(binary, streamName)) return;
        flag(ctx, binary, "unbounded extraction into " + variable
                + ": call " + streamName + ".width(N) first");
    }

    /** True for the standard input stream. */
    private static boolean isStream(String name) {
        return "cin".equals(name) || "std::cin".equals(name);
    }

    /** The name of an identifier expression. */
    private static String name(IASTIdExpression id) {
        IASTName name = id.getName();
        return name == null ? null : name.getRawSignature();
    }

    /** True when the variable is a character array declared in the function. */
    private static boolean isCharArray(IASTNode node, String variable) {
        IASTNode scope = enclosingFunction(node);
        if (scope == null) scope = node;
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(scope, stack);
        while (!stack.isEmpty()) {
            IASTNode current = stack.pop();
            if (current instanceof IASTSimpleDeclaration declaration) {
                for (IASTDeclarator declarator : declaration.getDeclarators()) {
                    if (declarator == null) continue;
                    if (!(declarator instanceof IASTArrayDeclarator array)) continue;
                    IASTName name = array.getName();
                    if (name == null || !variable.equals(name.getRawSignature())) {
                        continue;
                    }
                    if (isCharSpecifier(declaration)) return true;
                }
            }
            push(current, stack);
        }
        return false;
    }

    /** The function the node sits in, or {@code null}. */
    private static IASTNode enclosingFunction(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition) return cur;
        }
        return null;
    }

    /** True when the declaration has the type char. */
    private static boolean isCharSpecifier(IASTSimpleDeclaration declaration) {
        if (!(declaration.getDeclSpecifier() instanceof IASTSimpleDeclSpecifier spec)) {
            return false;
        }
        return spec.getType() == IASTSimpleDeclSpecifier.t_char;
    }

    /** True when a width call on the stream precedes the extraction. */
    private static boolean hasWidthBefore(IASTNode extraction, String stream) {
        IASTNode block = enclosingBlock(extraction);
        if (block == null) return false;
        long offset = offsetOf(extraction);
        for (IASTNode child : block.getChildren()) {
            if (child == null) continue;
            if (!(child instanceof IASTExpressionStatement statement)) continue;
            IASTExpression expression = statement.getExpression();
            if (!(expression instanceof IASTFunctionCallExpression call)) continue;
            if (!isWidthCall(call, stream)) continue;
            long callOffset = offsetOf(call);
            if (callOffset >= 0 && offset >= 0 && callOffset < offset) return true;
        }
        return false;
    }

    /** True for a call of the width member on the given stream. */
    private static boolean isWidthCall(IASTFunctionCallExpression call, String stream) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTFieldReference field)) return false;
        IASTName fieldName = field.getFieldName();
        if (fieldName == null || !"width".equals(fieldName.getRawSignature())) {
            return false;
        }
        IASTExpression owner = field.getFieldOwner();
        if (!(owner instanceof IASTIdExpression id)) return false;
        String ownerName = name(id);
        return ownerName != null && ownerName.equals(stream);
    }

    /** The block the node sits in, or {@code null}. */
    private static IASTNode enclosingBlock(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompoundStatement) return cur;
        }
        return null;
    }

    /** The offset of a node in the file, or -1. */
    private static long offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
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
