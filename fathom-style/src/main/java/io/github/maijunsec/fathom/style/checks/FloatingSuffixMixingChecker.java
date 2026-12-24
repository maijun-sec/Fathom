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
 * Content-derived rule id: "floating-suffix-mixing".
 *
 * <p>Detects: a floating constant whose suffix mixes the {@code f} and the
 * {@code l} suffix, for example {@code 1.5lf}.</p>
 *
 * <p>{@code f} selects the {@code float} type and {@code l} the
 * {@code long double} type; the two cannot be combined, so such a literal
 * is either rejected by the compiler or means something the author did not
 * intend.</p>
 */
public final class FloatingSuffixMixingChecker extends AbstractStyleCheck {

    public FloatingSuffixMixingChecker() {
        super("floating-suffix-mixing", "floating constant with a mixed f and l suffix",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_float_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null) return;
        String suffix = suffix(raw);
        boolean floatSuffix = suffix.indexOf('f') >= 0 || suffix.indexOf('F') >= 0;
        boolean longSuffix = suffix.indexOf('l') >= 0 || suffix.indexOf('L') >= 0;
        if (!floatSuffix || !longSuffix) return;
        flag(ctx, lit, "mixed floating suffix: " + raw);
    }

    /**
     * The suffix of a floating literal: the trailing {@code f}, {@code F},
     * {@code l}, {@code L}.
     *
     * <p>No other character can end a floating literal, so the exponent of
     * {@code 1.5e3} is not mistaken for a suffix.</p>
     */
    private static String suffix(String raw) {
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(raw.charAt(start - 1))) start--;
        return raw.substring(start, end);
    }

    private static boolean isSuffixCharacter(char c) {
        return c == 'f' || c == 'F' || c == 'l' || c == 'L';
    }
}
