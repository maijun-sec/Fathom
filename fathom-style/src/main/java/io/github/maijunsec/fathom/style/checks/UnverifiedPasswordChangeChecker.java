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
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "unverified-password-change".
 *
 * <p>Detects: a password change that is not preceded by a
 * verification.</p>
 *
 * <p>A password change without a check of the old password lets anybody
 * who can reach the function change the password of somebody else: the
 * function takes the new password and applies it, and nothing asks for
 * the old one. The verification is what turns the function from a
 * public door into a private one.</p>
 *
 * <p>The predicate: inside one function, a call whose name matches
 * {@code chpasswd}, {@code passwd}, {@code change_password},
 * {@code set_password} or {@code update_password}, with no earlier call
 * whose name matches {@code verify}, {@code check_password},
 * {@code authenticate}, {@code old_password} or {@code reauth}.</p>
 */
public final class UnverifiedPasswordChangeChecker extends AbstractStyleCheck {

    /** The callee names that change a password. */
    private static final Set<String> CHANGE_NAMES = Set.of(
            "chpasswd", "passwd", "change_password", "set_password",
            "update_password");

    /** The callee names that verify a password. */
    private static final Set<String> VERIFY_NAMES = Set.of(
            "verify", "check_password", "authenticate", "old_password", "reauth");

    public UnverifiedPasswordChangeChecker() {
        super("unverified-password-change", "password change without a prior verification",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        List<IASTFunctionCallExpression> calls = callsOf(body);
        boolean verified = false;
        for (IASTFunctionCallExpression call : calls) {
            String name = calleeName(call);
            if (name.isEmpty()) continue;
            String lower = name.toLowerCase(Locale.ROOT);
            if (matches(lower, VERIFY_NAMES)) {
                verified = true;
                continue;
            }
            if (!matches(lower, CHANGE_NAMES)) continue;
            if (verified) continue;
            flag(ctx, call, "password change without a prior verification: " + name);
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the name contains one of the fragments. */
    private static boolean matches(String name, Set<String> fragments) {
        for (String fragment : fragments) {
            if (name.contains(fragment)) return true;
        }
        return false;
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
        out.sort(Comparator.comparingInt(UnverifiedPasswordChangeChecker::offsetOf));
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
