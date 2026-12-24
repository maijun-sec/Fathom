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
 * Content-derived rule id: "long-literal-suffix".
 *
 * <p>Detects: an integer constant whose suffix contains a lowercase
 * {@code l}, for example {@code 100l} or {@code 100ul}. The digit one and
 * the letter l look alike in most fonts, so a lowercase l is a reading
 * hazard; the uppercase {@code L} is the form to use.</p>
 */
public final class LongLiteralSuffixChecker extends AbstractStyleCheck {

    public LongLiteralSuffixChecker() {
        super("long-literal-suffix", "integer constant with a lowercase long suffix",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null) return;
        if (suffix(raw).indexOf('l') < 0) return;
        flag(ctx, lit, "lowercase long suffix: " + raw);
    }

    /**
     * The suffix of an integer literal: the trailing {@code u}, {@code U},
     * {@code l}, {@code L}.
     *
     * <p>Only those four characters end a suffix, so the trailing
     * {@code f} of a hexadecimal literal is not mistaken for one.</p>
     */
    private static String suffix(String raw) {
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(raw.charAt(start - 1))) start--;
        return raw.substring(start, end);
    }

    private static boolean isSuffixCharacter(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }
}
