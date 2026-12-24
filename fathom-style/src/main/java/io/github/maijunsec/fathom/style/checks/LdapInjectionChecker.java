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
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "ldap-injection".
 *
 * <p>Detects: an LDAP filter built by string concatenation.</p>
 *
 * <p>An LDAP filter is a small language of its own, and the characters
 * that carry meaning in it - {@code *}, {@code (}, {@code )}, {@code \},
 * and the {@code =} of an attribute - are ordinary text in a C++ string.
 * A filter assembled by concatenation therefore lets the value decide
 * what the filter means: a name of {@code *)(uid=*)} turns a search for
 * one user into a search for all of them.</p>
 *
 * <p>The predicate: the call is one of the LDAP functions, and its filter
 * argument - the third argument - is a {@code +} concatenation rather than
 * a literal. A filter built by escaping every value is a filter that is
 * not a concatenation, and is left alone.</p>
 */
public final class LdapInjectionChecker extends AbstractStyleCheck {

    /** The LDAP functions that take a filter. */
    private static final Set<String> LDAP_FUNCTIONS = Set.of(
            "ldap_search", "ldap_search_ext", "ldap_bind", "ldap_modify",
            "ldap_modify_ext", "ldap_compare");

    /** The index of the filter argument. */
    private static final int FILTER_ARGUMENT = 2;

    public LdapInjectionChecker() {
        super("ldap-injection", "LDAP filter built by string concatenation",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!LDAP_FUNCTIONS.contains(name)) return;
        List<IASTExpression> arguments = argumentsOf(call);
        if (arguments.size() <= FILTER_ARGUMENT) return;
        IASTExpression filter = arguments.get(FILTER_ARGUMENT);
        if (!isConcatenation(filter)) return;
        flag(ctx, call, "LDAP filter built by string concatenation: " + name);
    }

    // ─────────────────────────── helpers ───────────────────────────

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

    /** Whether the expression is a {@code +} concatenation. */
    private static boolean isConcatenation(IASTExpression expression) {
        return expression instanceof IASTBinaryExpression binary
                && binary.getOperator() == IASTBinaryExpression.op_plus;
    }
}
