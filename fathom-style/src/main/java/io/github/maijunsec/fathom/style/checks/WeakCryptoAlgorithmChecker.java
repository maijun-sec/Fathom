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
 * Content-derived rule id: "weak-crypto-algorithm".
 *
 * <p>Detects: a call to a cryptographic algorithm that is broken.</p>
 *
 * <p>MD5 and SHA-1 have practical collision attacks, DES has a key small
 * enough to brute force, RC4 has biases in its keystream, and ECB mode
 * leaks the structure of the plaintext. A call to one of them is a call to
 * something that no longer protects anything.</p>
 *
 * <p>The predicate is a case-insensitive match on the callee's last name
 * segment, so {@code MD5}, {@code md5} and {@code EVP_md5} are all
 * reported, while {@code SHA256} - which is not on the list - is
 * not.</p>
 */
public final class WeakCryptoAlgorithmChecker extends AbstractStyleCheck {

    /** The algorithm names that are reported, in lower case. */
    private static final Set<String> WEAK = Set.of(
            "md5", "sha1", "des", "rc4", "ecb", "arcfour");

    public WeakCryptoAlgorithmChecker() {
        super("weak-crypto-algorithm", "use of a broken cryptographic algorithm",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        if (!WEAK.contains(lower)) return;
        flag(ctx, call, "use of a broken cryptographic algorithm: " + name);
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
