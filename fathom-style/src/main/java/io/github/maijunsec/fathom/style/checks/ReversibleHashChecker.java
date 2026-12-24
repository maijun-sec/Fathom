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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "reversible-hash".
 *
 * <p>Detects: a password stored as the digest of a reversible hash.</p>
 *
 * <p>MD5, SHA-1, SHA-256 and CRC32 are not password hashes: they are fast
 * and have no secret input, so an attacker who has the digest can recover
 * the password by trying the passwords people actually use. Storing such a
 * digest gives the attacker exactly what a password file gives them, only
 * faster.</p>
 *
 * <p>The predicate: the call is to one of the reversible hash functions
 * and its result is what a variable whose name reads like a password holds.
 * A digest that is stored under another name - a content checksum, a
 * nonces hash - is left alone.</p>
 */
public final class ReversibleHashChecker extends AbstractStyleCheck {

    /** The reversible hash functions, in lower case. */
    private static final Set<String> REVERSIBLE = Set.of(
            "md5", "sha1", "sha256", "crc32", "hash");

    /** The name fragments that read like a password. */
    private static final Set<String> PASSWORD_FRAGMENTS =
            Set.of("pass", "pwd", "secret", "credential");

    public ReversibleHashChecker() {
        super("reversible-hash", "password stored as a reversible hash",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!REVERSIBLE.contains(name.toLowerCase(Locale.ROOT))) return;
        String target = targetNameOf(call);
        if (target == null) return;
        if (!isPasswordName(target)) return;
        flag(ctx, call, "password stored as a reversible hash: " + name);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * The name of the variable the call's result ends up in.
     *
     * <p>Two shapes count: the call is the value of an initialiser
     * ({@code std::string h = md5(p);}), or it is the right-hand side of
     * an assignment ({@code h = md5(p);}).</p>
     */
    private static String targetNameOf(IASTFunctionCallExpression call) {
        IASTNode parent = call.getParent();
        if (parent instanceof IASTEqualsInitializer initializer) {
            IASTNode owner = initializer.getParent();
            if (!(owner instanceof IASTDeclarator declarator)) return null;
            IASTName name = declarator.getName();
            return name == null ? null : name.getRawSignature();
        }
        if (parent instanceof IASTBinaryExpression binary
                && binary.getOperator() == IASTBinaryExpression.op_assign) {
            IASTExpression left = binary.getOperand1();
            if (!(left instanceof IASTIdExpression id)) return null;
            IASTName name = id.getName();
            return name == null ? null : name.getRawSignature();
        }
        return null;
    }

    /** Whether the name reads like the name of a password. */
    private static boolean isPasswordName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fragment : PASSWORD_FRAGMENTS) {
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
}
