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

import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "octal-constant".
 *
 * <p>Detects: an octal integer constant - an integer literal that starts
 * with a zero and is neither the plain number {@code 0} nor a hexadecimal
 * literal.</p>
 *
 * <p>The C and C++ grammars make {@code 0u}, {@code 0L} and {@code 00}
 * octal literals, so they are reported as well. A bare {@code 0} is left
 * alone: it reads as the number zero rather than as an octal form.</p>
 */
public final class OctalConstantChecker extends AbstractStyleCheck {

    public OctalConstantChecker() {
        super("octal-constant", "octal integer constant (leading zero)",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null || raw.length() < 2) return;
        if (raw.charAt(0) != '0') return;
        char second = raw.charAt(1);
        if (second == 'x' || second == 'X') return;   // hexadecimal
        flag(ctx, lit, "octal integer constant: " + raw);
    }
}
