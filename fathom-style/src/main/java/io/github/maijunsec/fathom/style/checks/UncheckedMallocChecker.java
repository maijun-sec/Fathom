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
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTArraySubscriptExpression;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unchecked-malloc".
 *
 * <p>Detects: a pointer that is initialised from {@code malloc} or
 * {@code calloc}, then dereferenced, without a null test anywhere in the
 * function.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 21.6.1 - dynamic memory has to be
 * handled with care. An allocation that fails returns a null pointer, and
 * dereferencing it is undefined behaviour.</p>
 *
 * <h2>What counts as a null test</h2>
 * <ul>
 *   <li>a comparison of the pointer with {@code NULL}, {@code nullptr} or
 *       zero, with either equality or inequality;</li>
 *   <li>a negation of the pointer ({@code if (!p)});</li>
 *   <li>an {@code assert(p)} call.</li>
 * </ul>
 *
 * <p>A null test anywhere in the function counts, not only one that comes
 * before the dereference: the rule cannot tell which path reaches the
 * dereference, so it stays quiet as soon as the function tests the pointer
 * at all.</p>
 */
public final class UncheckedMallocChecker extends AbstractStyleCheck {

    /** The allocation functions the rule watches. */
    private static final Set<String> ALLOCATORS = Set.of("malloc", "calloc");

    public UncheckedMallocChecker() {
        super("unchecked-malloc", "allocation result not checked for null",
              ADVISORY, IASTEqualsInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEqualsInitializer equals)) return;
        IASTInitializerClause clause = equals.getInitializerClause();
        String allocator = allocationCall(clause);
        if (allocator == null) return;
        IASTNode parent = equals.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return;
        IASTName name = declarator.getName();
        if (name == null) return;
        String variable = name.getRawSignature();
        if (variable == null || variable.isEmpty()) return;
        IASTFunctionDefinition function = enclosingFunction(equals);
        if (function == null) return;
        if (isNullTested(function.getBody(), variable)) return;
        if (!isDereferenced(function.getBody(), variable)) return;
        flag(ctx, declarator, "result of " + allocator
                + " is dereferenced without a null test: " + variable);
    }

    /** The allocation function the initialiser calls, or {@code null}. */
    private static String allocationCall(IASTInitializerClause clause) {
        IASTExpression expression = unwrapCast(clause);
        if (!(expression instanceof IASTFunctionCallExpression call)) return null;
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        String calleeName = name.getRawSignature();
        if (calleeName == null) return null;
        return ALLOCATORS.contains(calleeName) ? calleeName : null;
    }

    /** Look through the cast a malloc result is usually wrapped in. */
    private static IASTExpression unwrapCast(IASTInitializerClause clause) {
        if (!(clause instanceof IASTExpression expression)) return null;
        while (expression instanceof IASTCastExpression cast) {
            IASTExpression operand = cast.getOperand();
            if (operand == null) return null;
            expression = operand;
        }
        return expression;
    }

    /** The nearest enclosing function definition, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        for (IASTNode cur = node; cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTFunctionDefinition fn) return fn;
        }
        return null;
    }

    /** True when the function tests the pointer against null. */
    private static boolean isNullTested(IASTNode root, String variable) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(root, stack);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTBinaryExpression binary
                    && (binary.getOperator() == IASTBinaryExpression.op_equals
                        || binary.getOperator() == IASTBinaryExpression.op_notequals)) {
                if (isPointerAgainstNull(binary.getOperand1(), binary.getOperand2(), variable)
                        || isPointerAgainstNull(binary.getOperand2(), binary.getOperand1(), variable)) {
                    return true;
                }
            }
            if (node instanceof IASTUnaryExpression unary
                    && unary.getOperator() == IASTUnaryExpression.op_not
                    && isIdentifier(unary.getOperand(), variable)) {
                return true;
            }
            if (node instanceof IASTFunctionCallExpression call
                    && isAssertOf(call, variable)) {
                return true;
            }
            push(node, stack);
        }
        return false;
    }

    /** True when one side is the pointer and the other side is null. */
    private static boolean isPointerAgainstNull(IASTExpression pointer,
                                                IASTExpression other,
                                                String variable) {
        if (!isIdentifier(pointer, variable)) return false;
        if (other instanceof IASTIdExpression id) {
            IASTName name = id.getName();
            String text = name == null ? null : name.getRawSignature();
            return "NULL".equals(text) || "nullptr".equals(text);
        }
        if (other instanceof IASTLiteralExpression literal) {
            return literal.getKind() == IASTLiteralExpression.lk_integer_constant
                    && "0".equals(text(literal));
        }
        return false;
    }

    /** True for an assert call on the pointer. */
    private static boolean isAssertOf(IASTFunctionCallExpression call, String variable) {
        IASTExpression callee = call.getFunctionNameExpression();
        if (!(callee instanceof IASTIdExpression id)) return false;
        IASTName name = id.getName();
        if (name == null || !"assert".equals(name.getRawSignature())) return false;
        IASTInitializerClause[] arguments = call.getArguments();
        if (arguments == null || arguments.length == 0) return false;
        return arguments[0] instanceof IASTIdExpression argument
                && isIdentifier(argument, variable);
    }

    /** True when the function dereferences the pointer. */
    private static boolean isDereferenced(IASTNode root, String variable) {
        Deque<IASTNode> stack = new ArrayDeque<>();
        push(root, stack);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTUnaryExpression unary
                    && unary.getOperator() == IASTUnaryExpression.op_star
                    && isIdentifier(unary.getOperand(), variable)) {
                return true;
            }
            if (node instanceof IASTArraySubscriptExpression subscript
                    && isIdentifier(subscript.getArrayExpression(), variable)) {
                return true;
            }
            push(node, stack);
        }
        return false;
    }

    /** True when the expression is an identifier with the given name. */
    private static boolean isIdentifier(IASTExpression expression, String name) {
        if (!(expression instanceof IASTIdExpression id)) return false;
        IASTName idName = id.getName();
        return idName != null && name.equals(idName.getRawSignature());
    }

    /** The text of a literal, with the whitespace collapsed. */
    private static String text(IASTLiteralExpression literal) {
        String raw = literal.getRawSignature();
        return raw == null ? "" : raw.replaceAll("\\s+", "").trim();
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
