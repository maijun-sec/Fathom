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

import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "info-exposure-env-var".
 *
 * <p>Detects: an environment variable read into the program's own
 * storage.</p>
 *
 * <p>The environment of a process routinely holds credentials: an API
 * token, a database password, a signing key. A program that copies such a
 * value into a buffer has taken it out of the environment, where it was at
 * least out of reach of the rest of the process, and into a place that
 * ends up in log files, core dumps and crash reports.</p>
 *
 * <p>The predicate: a {@code getenv} call whose result is passed to a
 * function that <em>copies</em> it ({@code strcpy}, {@code strcat},
 * {@code sprintf}, {@code snprintf}, {@code memcpy}, {@code strncpy}). The
 * value then lives in the program's own storage, where it ends up in log
 * files, core dumps and crash reports.</p>
 *
 * <p>Merely holding the pointer — {@code const char* p = getenv("X");} — is
 * not reported: the environment still owns the bytes, and nothing has been
 * copied out of it. A {@code getenv} that is only compared against null is
 * not reported either.</p>
 */
public final class InfoExposureEnvVarChecker extends AbstractStyleCheck {

    /** The functions that copy their argument into a buffer. */
    private static final Set<String> COPY_FUNCTIONS = Set.of(
            "strcpy", "strcat", "sprintf", "snprintf", "memcpy", "strncpy");

    public InfoExposureEnvVarChecker() {
        super("info-exposure-env-var", "environment variable read into program storage",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!COPY_FUNCTIONS.contains(name)) return;

        for (IASTExpression argument : argumentsOf(call)) {
            if (!isGetenvCall(argument)) continue;
            flag(ctx, call, "environment variable copied into program storage: " + name);
            return;
        }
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

    /**
     * Whether the expression is a call to {@code getenv}.
     */
    private static boolean isGetenvCall(IASTExpression expression) {
        if (!(expression instanceof IASTFunctionCallExpression call)) return false;
        return "getenv".equals(calleeName(call));
    }
}
