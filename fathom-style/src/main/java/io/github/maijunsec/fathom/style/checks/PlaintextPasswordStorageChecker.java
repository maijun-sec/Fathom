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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "plaintext-password-storage".
 *
 * <p>Detects: a password held in clear text and then stored - written into
 * a structure or handed to a call that persists it.</p>
 *
 * <p>A password that is only compared against, or that lives for a moment
 * in a local variable, is a password the program needs. A password that is
 * written into a configuration structure, into a database row or into a
 * log file is a password that outlives the check and that the next person
 * to read the store can read too.</p>
 *
 * <p>The predicate has two halves. First the translation unit is scanned
 * for the variables that hold a password in clear text: a name that reads
 * like a password, initialised from a string literal. Then a finding is
 * reported where one of those variables is stored - assigned to a member
 * of a structure, or passed to a call whose name says it persists
 * ({@code store}, {@code save}, {@code write}, {@code set}, {@code put},
 * {@code post}, {@code insert}, {@code record}).</p>
 *
 * <p>The set of clear-text passwords is rebuilt for every translation unit
 * in {@link #init}, because the checker instance is reused from file to
 * file.</p>
 */
public final class PlaintextPasswordStorageChecker extends AbstractStyleCheck {

    /** The name fragments that read like a password. */
    private static final Set<String> PASSWORD_FRAGMENTS =
            Set.of("pass", "pwd", "secret", "credential");

    /** The callee name fragments that say the argument is persisted. */
    private static final Set<String> PERSISTENCE_FRAGMENTS =
            Set.of("store", "save", "write", "set", "put", "post", "insert", "record");

    /** The variables that hold a password in clear text. */
    private final Set<String> clearTextPasswords = new LinkedHashSet<>();

    public PlaintextPasswordStorageChecker() {
        super("plaintext-password-storage", "password stored in clear text",
              REQUIRED, IASTFunctionCallExpression.class, IASTBinaryExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        clearTextPasswords.clear();
        collectClearTextPasswords(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            checkCall(call, ctx);
            return;
        }
        if (node instanceof IASTBinaryExpression binary) {
            checkAssignment(binary, ctx);
        }
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** A call that persists one of the clear-text passwords. */
    private void checkCall(IASTFunctionCallExpression call, StyleContext ctx) {
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!isPersistenceCall(name)) return;
        for (IASTExpression argument : argumentsOf(call)) {
            if (!(argument instanceof IASTIdExpression id)) continue;
            IASTName idName = id.getName();
            if (idName == null) continue;
            String variable = idName.getRawSignature();
            if (variable == null) continue;
            if (!clearTextPasswords.contains(variable)) continue;
            flag(ctx, call, "password stored in clear text by '" + name + "'");
            return;
        }
    }

    /** An assignment of one of the clear-text passwords to a member. */
    private void checkAssignment(IASTBinaryExpression binary, StyleContext ctx) {
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        IASTExpression left = binary.getOperand1();
        if (!(left instanceof IASTFieldReference)) return;
        IASTExpression right = binary.getOperand2();
        if (!(right instanceof IASTIdExpression id)) return;
        IASTName idName = id.getName();
        if (idName == null) return;
        String variable = idName.getRawSignature();
        if (variable == null) return;
        if (!clearTextPasswords.contains(variable)) return;
        flag(ctx, binary, "password stored in clear text in a structure member");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Collects the variables that hold a password in clear text. */
    private void collectClearTextPasswords(IASTNode root) {
        for (IASTSimpleDeclaration declaration : declarationsOf(root)) {
            for (IASTDeclarator declarator : declaration.getDeclarators()) {
                IASTName name = declarator.getName();
                if (name == null) continue;
                String variable = name.getRawSignature();
                if (variable == null) continue;
                if (!isPasswordName(variable)) continue;
                if (!isStringInitialiser(declarator)) continue;
                clearTextPasswords.add(variable);
            }
        }
    }

    /** Every simple declaration in the tree. */
    private static List<IASTSimpleDeclaration> declarationsOf(IASTNode root) {
        List<IASTSimpleDeclaration> out = new ArrayList<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTSimpleDeclaration declaration) out.add(declaration);
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        return out;
    }

    /** Whether the declarator is initialised from a string literal. */
    private static boolean isStringInitialiser(IASTDeclarator declarator) {
        for (IASTNode child : declarator.getChildren()) {
            if (!(child instanceof IASTEqualsInitializer initializer)) continue;
            IASTInitializerClause clause = initializer.getInitializerClause();
            if (!(clause instanceof IASTLiteralExpression literal)) continue;
            if (literal.getKind() == IASTLiteralExpression.lk_string_literal) return true;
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

    /** Whether the callee name says the argument is persisted. */
    private static boolean isPersistenceCall(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fragment : PERSISTENCE_FRAGMENTS) {
            if (lower.contains(fragment)) return true;
        }
        return false;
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
        if (clause instanceof IASTEqualsInitializer equals) {
            IASTInitializerClause inner = equals.getInitializerClause();
            return inner instanceof IASTExpression expression ? expression : null;
        }
        if (clause instanceof IASTExpression expression) return expression;
        return null;
    }
}
