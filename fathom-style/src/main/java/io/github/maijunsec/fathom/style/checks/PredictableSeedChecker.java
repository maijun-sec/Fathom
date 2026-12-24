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

import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerList;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNamedTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "predictable-seed".
 *
 * <p>Detects: a pseudo-random generator seeded with a constant.</p>
 *
 * <p>A generator seeded with a constant produces the same sequence on
 * every run and on every machine. Anything derived from that sequence - a
 * session identifier, a password reset token, a nonce - is then known to
 * anyone who has read the source.</p>
 *
 * <p>The predicate has two shapes: a seeding call whose seed argument is
 * an integer literal ({@code srand(42)}), and a declaration of a
 * generator object whose initialiser list holds an integer literal
 * ({@code std::mt19937 rng{42};}).</p>
 */
public final class PredictableSeedChecker extends AbstractStyleCheck {

    /** The functions that seed a generator. */
    private static final Set<String> SEEDING_FUNCTIONS = Set.of(
            "srand", "srandom", "srand48", "seed_rand", "init_genrand");

    /** The generator types that take a seed. */
    private static final Set<String> GENERATOR_TYPES = Set.of(
            "mt19937", "mt19937_64", "minstd_rand", "minstd_rand0",
            "minstd_rand0x", "default_random_engine");

    public PredictableSeedChecker() {
        super("predictable-seed", "pseudo-random generator seeded with a constant",
              REQUIRED, IASTFunctionCallExpression.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            checkCall(call, ctx);
            return;
        }
        if (node instanceof IASTSimpleDeclaration declaration) {
            checkDeclaration(declaration, ctx);
        }
    }

    // ─────────────────────────── the rule ───────────────────────────

    /** A seeding call with a constant seed. */
    private void checkCall(IASTFunctionCallExpression call, StyleContext ctx) {
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!SEEDING_FUNCTIONS.contains(name)) return;
        IASTInitializerClause[] clauses = call.getArguments();
        if (clauses == null || clauses.length == 0) return;
        IASTInitializerClause clause = clauses[0];
        if (clause == null) return;
        IASTExpression expression = expressionOf(clause);
        if (expression == null) return;
        if (!isIntegerLiteral(expression)) return;
        flag(ctx, call, "pseudo-random generator seeded with a constant: " + name);
    }

    /** A generator object declared with a constant seed. */
    private void checkDeclaration(IASTSimpleDeclaration declaration, StyleContext ctx) {
        String type = typeNameOf(declaration);
        if (type == null) return;
        if (!GENERATOR_TYPES.contains(type)) return;
        for (IASTDeclarator declarator : declaration.getDeclarators()) {
            IASTInitializerList list = initializerListOf(declarator);
            if (list == null) continue;
            for (IASTInitializerClause clause : list.getClauses()) {
                if (clause == null) continue;
                IASTExpression expression = expressionOf(clause);
                if (expression == null) continue;
                if (!isIntegerLiteral(expression)) continue;
                flag(ctx, declarator, "pseudo-random generator seeded with a constant: " + type);
                return;
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The type a declaration was written with, without the qualifier. */
    private static String typeNameOf(IASTSimpleDeclaration declaration) {
        if (!(declaration.getDeclSpecifier() instanceof IASTNamedTypeSpecifier specifier)) {
            return null;
        }
        IASTName name = specifier.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        if (raw == null) return null;
        int scope = raw.lastIndexOf("::");
        if (scope >= 0) raw = raw.substring(scope + 2);
        return raw.trim();
    }

    /** The initialiser list of a declarator, when it has one. */
    private static IASTInitializerList initializerListOf(IASTDeclarator declarator) {
        for (IASTNode child : declarator.getChildren()) {
            if (child instanceof IASTInitializerList list) return list;
        }
        return null;
    }

    /** Whether the expression is an integer literal. */
    private static boolean isIntegerLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        return literal.getKind() == IASTLiteralExpression.lk_integer_constant;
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
}
