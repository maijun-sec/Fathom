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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "improper-cleanup".
 *
 * <p>Detects: a resource that is acquired and not released on every way
 * out of the function.</p>
 *
 * <p>A file that is opened, a block that is allocated and a mutex that is
 * taken have to be given back on every path, not only on the path the
 * function ends with. An early return - the error path, the "not found"
 * path - skips the release, and the resource leaks: the file stays open,
 * the memory stays taken, and the mutex stays locked.</p>
 *
 * <p>The predicate: a resource acquired by {@code fopen},
 * {@code malloc}, {@code calloc}, {@code realloc} or
 * {@code pthread_mutex_lock} whose result is stored in a local variable,
 * and a {@code return} that happens before any matching release
 * ({@code fclose}, {@code free}, {@code pthread_mutex_unlock}) of that
 * variable.</p>
 */
public final class ImproperCleanupChecker extends AbstractStyleCheck {

    /** The calls that acquire a resource, and the call that releases it. */
    private static final Map<String, String> RESOURCES = resources();

    private static Map<String, String> resources() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("fopen", "fclose");
        map.put("malloc", "free");
        map.put("calloc", "free");
        map.put("realloc", "free");
        map.put("pthread_mutex_lock", "pthread_mutex_unlock");
        return map;
    }

    public ImproperCleanupChecker() {
        super("improper-cleanup", "resource not released on every path",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        Map<String, Integer> acquired = acquiredResources(body);
        if (acquired.isEmpty()) return;

        List<IASTFunctionCallExpression> calls = callsOf(body);
        List<IASTReturnStatement> returns = returnsOf(body);

        for (Map.Entry<String, Integer> entry : acquired.entrySet()) {
            String variable = entry.getKey();
            int acquiredAt = entry.getValue();
            int release = releaseOf(variable, calls);
            for (IASTReturnStatement statement : returns) {
                int at = offsetOf(statement);
                if (at < acquiredAt) continue;
                if (release >= 0 && release < at) continue;
                flag(ctx, statement, "resource '" + variable
                        + "' is not released on this path");
                break;
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * The offset of the release of a variable, or {@code -1} when the
     * function holds none.
     */
    private static int releaseOf(String variable, List<IASTFunctionCallExpression> calls) {
        for (IASTFunctionCallExpression call : calls) {
            String name = calleeName(call);
            if (!isReleaseName(name)) continue;
            for (IASTExpression argument : argumentsOf(call)) {
                String released = identifierOf(argument);
                if (variable.equals(released)) return offsetOf(call);
            }
        }
        return -1;
    }

    /** Whether the callee name releases a resource. */
    private static boolean isReleaseName(String name) {
        for (String release : RESOURCES.values()) {
            if (release.equals(name)) return true;
        }
        return false;
    }

    /** The local variables that hold an acquired resource. */
    private static Map<String, Integer> acquiredResources(IASTNode root) {
        Map<String, Integer> out = new LinkedHashMap<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTSimpleDeclaration declaration) {
                for (IASTDeclarator declarator : declaration.getDeclarators()) {
                    IASTName name = declarator.getName();
                    if (name == null) continue;
                    String variable = name.toString();
                    for (IASTNode child : declarator.getChildren()) {
                        if (!(child instanceof IASTEqualsInitializer initializer)) continue;
                        IASTInitializerClause clause = initializer.getInitializerClause();
                        IASTExpression expression = expressionOf(clause);
                        if (expression == null) continue;
                        if (!(expression instanceof IASTFunctionCallExpression call)) continue;
                        String callee = calleeName(call);
                        if (!RESOURCES.containsKey(callee)) continue;
                        out.putIfAbsent(variable, offsetOf(declarator));
                    }
                }
            }
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        return out;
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
        out.sort(Comparator.comparingInt(ImproperCleanupChecker::offsetOf));
        return out;
    }

    /** The return statements of a function body, in source order. */
    private static List<IASTReturnStatement> returnsOf(IASTNode root) {
        List<IASTReturnStatement> out = new ArrayList<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTReturnStatement statement) out.add(statement);
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        out.sort(Comparator.comparingInt(ImproperCleanupChecker::offsetOf));
        return out;
    }

    /** The name an expression names, or {@code null}. */
    private static String identifierOf(IASTExpression expression) {
        if (!(expression instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        return name.getRawSignature();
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
        if (clause == null) return null;
        if (clause instanceof IASTEqualsInitializer equals) {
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
