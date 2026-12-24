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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "weak-prng".
 *
 * <p>Detects: a call to a pseudo-random generator that is not fit for
 * anything that needs unpredictability.</p>
 *
 * <p>{@code rand}, {@code srand}, {@code random}, {@code srandom} and
 * {@code drand48} produce a short, repeating sequence that an attacker can
 * reproduce from a handful of observed outputs. They are fine for jitter and
 * useless for a key, a nonce, a session identifier or a password reset
 * token.</p>
 *
 * <p>The predicate is a name match on the callee's last name segment;
 * {@code std::random_shuffle} is a different name and is not reported
 * here.</p>
 */
public final class WeakPrngChecker extends AbstractStyleCheck {

    /** The generator names that are reported. */
    private static final Set<String> WEAK = Set.of(
            "rand", "srand", "random", "srandom", "drand48");

    public WeakPrngChecker() {
        super("weak-prng", "use of a weak pseudo-random generator",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!WEAK.contains(name)) return;
        flag(ctx, call, "use of a weak pseudo-random generator: " + name);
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
}
