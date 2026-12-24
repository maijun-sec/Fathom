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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "sensitive-data-not-cleared".
 *
 * <p>Detects: a buffer that holds a password and is released without
 * being cleared first.</p>
 *
 * <p>Releasing a buffer returns it to the allocator, but it does not
 * erase it: the bytes stay where they are until something else is
 * written over them. A core dump, a swap file or a later reader of the
 * same page then sees the password that was in the buffer.</p>
 *
 * <p>The predicate: a {@code free} or a {@code delete} of a variable
 * whose name reads like a password, in a function that holds no
 * {@code memset}, {@code bzero}, {@code explicit_bzero} or
 * {@code SecureZeroMemory} call on that variable before the release.</p>
 */
public final class SensitiveDataNotClearedChecker extends AbstractStyleCheck {

    /** The name fragments that read like a password. */
    private static final Set<String> PASSWORD_FRAGMENTS =
            Set.of("pass", "pwd", "secret", "credential");

    /** The calls that erase a buffer. */
    private static final Set<String> CLEARING_CALLS = Set.of(
            "memset", "bzero", "explicit_bzero", "SecureZeroMemory");

    public SensitiveDataNotClearedChecker() {
        super("sensitive-data-not-cleared", "sensitive buffer released without being cleared",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        List<IASTFunctionCallExpression> calls = callsOf(body);
        List<ICPPASTDeleteExpression> deletes = deletesOf(body);

        for (IASTFunctionCallExpression call : calls) {
            if (!"free".equals(calleeName(call))) continue;
            List<IASTExpression> arguments = argumentsOf(call);
            if (arguments.isEmpty()) continue;
            String variable = identifierOf(arguments.get(0));
            if (variable == null) continue;
            if (!isPasswordName(variable)) continue;
            if (isClearedBefore(calls, variable, offsetOf(call))) continue;
            flag(ctx, call, "sensitive buffer released without being cleared: " + variable);
        }

        for (ICPPASTDeleteExpression deleteExpression : deletes) {
            IASTExpression operand = deleteExpression.getOperand();
            if (operand == null) continue;
            String variable = identifierOf(operand);
            if (variable == null) continue;
            if (!isPasswordName(variable)) continue;
            if (isClearedBefore(calls, variable, offsetOf(deleteExpression))) continue;
            flag(ctx, deleteExpression,
                    "sensitive buffer released without being cleared: " + variable);
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether a clearing call on the variable precedes the release. */
    private static boolean isClearedBefore(List<IASTFunctionCallExpression> calls,
                                           String variable, int release) {
        for (IASTFunctionCallExpression call : calls) {
            String name = calleeName(call);
            if (!CLEARING_CALLS.contains(name)) continue;
            if (offsetOf(call) >= release && release >= 0) continue;
            for (IASTExpression argument : argumentsOf(call)) {
                String cleared = identifierOf(argument);
                if (variable.equals(cleared)) return true;
            }
        }
        return false;
    }

    /** Whether the name reads like the name of a password. */
    private static boolean isPasswordName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fragment : PASSWORD_FRAGMENTS) {
            if (lower.contains(fragment)) return true;
        }
        return false;
    }

    /** The name an expression names, or {@code null}. */
    private static String identifierOf(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        return name.getRawSignature();
    }

    /** The calls of a function body, in source order. */
    private static List<IASTFunctionCallExpression> callsOf(IASTNode root) {
        List<IASTFunctionCallExpression> out = new ArrayList<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTFunctionCallExpression call) out.add(call);
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        out.sort(Comparator.comparingInt(SensitiveDataNotClearedChecker::offsetOf));
        return out;
    }

    /** The delete expressions of a function body. */
    private static List<ICPPASTDeleteExpression> deletesOf(IASTNode root) {
        List<ICPPASTDeleteExpression> out = new ArrayList<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof ICPPASTDeleteExpression deleteExpression) {
                out.add(deleteExpression);
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        out.sort(Comparator.comparingInt(SensitiveDataNotClearedChecker::offsetOf));
        return out;
    }

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /** The expressions a call passes, in order. */
    private static List<IASTExpression> argumentsOf(IASTFunctionCallExpression call) {
        List<IASTExpression> out = new ArrayList<>();
        IASTInitializerClause[] clauses = call.getArguments();
        if (clauses == null) return out;
        for (IASTInitializerClause clause : clauses) {
            if (clause == null) continue;
            IASTExpression expression = expressionOf(clause);
            if (expression != null) out.add(expression);
        }
        return out;
    }

    /** The expression an initializer clause carries. */
    private static IASTExpression expressionOf(IASTInitializerClause clause) {
        if (clause instanceof org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }

    /** The offset of a node in the source, or {@code -1} when it has none. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
    }
}
