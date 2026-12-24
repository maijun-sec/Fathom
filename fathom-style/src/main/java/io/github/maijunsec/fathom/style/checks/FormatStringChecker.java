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
import java.util.Map;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "format-string".
 *
 * <p>Detects: a printf-family call whose format argument is not a string
 * literal.</p>
 *
 * <p>The format argument of a printf-family function is a program, not
 * text: every {@code %} in it starts a conversion, and the conversions read
 * arguments the caller passed. A format string that comes from the outside
 * therefore lets the outside say how many arguments to read and where to
 * write them, which is a memory corruption and an information leak at
 * once.</p>
 *
 * <p>The predicate: the callee is a printf-family function, and the
 * argument at that family's format index is not a string literal. A literal
 * format string with conversions is fine - the conversions are checked
 * against the arguments by the compiler.</p>
 */
public final class FormatStringChecker extends AbstractStyleCheck {

    /** The printf-family functions and the index of their format argument. */
    private static final Map<String, Integer> FORMAT_INDEX = Map.of(
            "printf", 0,
            "fprintf", 1,
            "sprintf", 1,
            "snprintf", 2,
            "syslog", 2,
            "wprintf", 0);

    public FormatStringChecker() {
        super("format-string", "format argument is not a string literal",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        Integer index = FORMAT_INDEX.get(name);
        if (index == null) return;
        List<IASTExpression> arguments = argumentsOf(call);
        if (arguments.size() <= index) return;
        IASTExpression format = arguments.get(index);
        if (isStringLiteral(format)) return;
        flag(ctx, call, "format argument is not a string literal: " + name);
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

    /** Whether the expression is a string literal. */
    private static boolean isStringLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        return literal.getKind() == IASTLiteralExpression.lk_string_literal;
    }
}
