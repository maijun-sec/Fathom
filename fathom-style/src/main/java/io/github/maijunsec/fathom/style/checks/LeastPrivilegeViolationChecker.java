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
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "least-privilege-violation".
 *
 * <p>Detects: a privilege that is lowered and never given back.</p>
 *
 * <p>{@code setuid(0)} makes the process the superuser, and
 * {@code chmod(path, 0777)} makes a file writable by everybody. Both
 * are fine for the moment they are needed and wrong for the rest of the
 * program's life: the process keeps the privilege it was given, and
 * every bug in the program after that point runs with it.</p>
 *
 * <p>The predicate: a call to {@code setuid} or {@code seteuid} with the
 * argument zero, or a call to {@code chmod} with the mode 0777, in a
 * function that holds no restoring call after it - a {@code setuid} with
 * a non-zero argument, or a {@code chmod} with a mode that is not
 * permissive.</p>
 */
public final class LeastPrivilegeViolationChecker extends AbstractStyleCheck {

    /** The mode that gives a file to everybody. */
    private static final int PERMISSIVE_MODE = 0777;

    public LeastPrivilegeViolationChecker() {
        super("least-privilege-violation", "privilege lowered and not restored",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        List<IASTFunctionCallExpression> calls = callsOf(body);
        for (int i = 0; i < calls.size(); i++) {
            IASTFunctionCallExpression call = calls.get(i);
            String name = calleeName(call);
            if (name.isEmpty()) continue;
            if (!lowersPrivilege(call, name)) continue;
            if (hasRestoringCall(calls, i)) continue;
            flag(ctx, call, "privilege lowered and not restored: " + name);
        }
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** Whether the call lowers the privilege of the process or the file. */
    private static boolean lowersPrivilege(IASTFunctionCallExpression call, String name) {
        List<IASTExpression> arguments = argumentsOf(call);
        if (arguments.isEmpty()) return false;
        if (name.equals("setuid") || name.equals("seteuid")) {
            Long id = integerValue(arguments.get(0));
            return id != null && id == 0L;
        }
        if (name.equals("chmod")) {
            if (arguments.size() < 2) return false;
            Long mode = integerValue(arguments.get(1));
            return mode != null && mode == PERMISSIVE_MODE;
        }
        return false;
    }

    /** Whether a call after the lowering gives the privilege back. */
    private static boolean hasRestoringCall(List<IASTFunctionCallExpression> calls, int from) {
        for (int i = from + 1; i < calls.size(); i++) {
            IASTFunctionCallExpression call = calls.get(i);
            String name = calleeName(call);
            List<IASTExpression> arguments = argumentsOf(call);
            if (arguments.isEmpty()) continue;
            if (name.equals("setuid") || name.equals("seteuid")) {
                Long id = integerValue(arguments.get(0));
                if (id != null && id != 0L) return true;
                continue;
            }
            if (name.equals("chmod")) {
                if (arguments.size() < 2) continue;
                Long mode = integerValue(arguments.get(1));
                if (mode != null && mode != PERMISSIVE_MODE) return true;
            }
        }
        return false;
    }

    // ─────────────────────────── helpers ───────────────────────────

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
        out.sort(Comparator.comparingInt(LeastPrivilegeViolationChecker::offsetOf));
        return out;
    }

    /** The value of an integer literal, or {@code null} when it cannot be read. */
    private static Long integerValue(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return null;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return null;
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffix(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && digits.charAt(0) == '0'
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return Long.parseLong(digits.substring(2), 16);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return Long.parseLong(digits.substring(1), 8);
            }
            return Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** Whether the character is an integer literal suffix. */
    private static boolean isSuffix(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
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
