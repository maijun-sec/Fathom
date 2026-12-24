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
 * Content-derived rule id: "dangerous-function".
 *
 * <p>Detects: a call to a function whose semantics cannot be made safe in
 * portable code - a buffer overrun waiting to happen, a command handed to a
 * shell, or a privilege change the caller does not control.</p>
 *
 * <p>The listed functions either write into a buffer whose size the callee
 * cannot know ({@code strcpy}, {@code strcat}, {@code sprintf}), read into a
 * buffer of unknown size ({@code gets}), run a command through a shell
 * ({@code system}, {@code popen}, the {@code exec} family), allocate on the
 * stack from a size the caller controls ({@code alloca}), create a temporary
 * file with a name an attacker can predict ({@code tmpnam}, {@code mktemp}),
 * change the process identity ({@code setuid}), change the root directory
 * ({@code chroot}), or replace a signal handler with one that cannot be
 * restored ({@code signal}).</p>
 *
 * <p>The predicate is a name match on the callee's last name segment, so
 * {@code std::system} and {@code ::system} are reported as well.</p>
 */
public final class DangerousFunctionChecker extends AbstractStyleCheck {

    /** The callee names that are reported. */
    public static final Set<String> DANGEROUS = Set.of(
            "strcpy", "strcat", "sprintf", "vsprintf", "gets", "system", "popen",
            "exec", "execl", "execv", "execve", "alloca", "tmpnam", "mktemp",
            "setuid", "chroot", "signal");

    public DangerousFunctionChecker() {
        super("dangerous-function", "call to a function with dangerous semantics",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        String name = calleeName(call);
        if (name.isEmpty()) return;
        if (!DANGEROUS.contains(name)) return;
        flag(ctx, call, "call to a function with dangerous semantics: " + name);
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
