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
 * Content-derived rule id: "numeric-literal".
 *
 * <p>Detects: a magic number - an integer constant whose value is large
 * enough that it should have been given a name.</p>
 *
 * <p>The threshold is the value below which a number reads as a plain
 * count rather than as a named quantity; a constant at or above it is
 * expected to be written as a named constant instead of inlined at the
 * point of use.</p>
 */
public final class NumericLiteralChecker extends AbstractStyleCheck {

    /** The smallest absolute value that is reported as a magic number. */
    private static final long MAGIC_THRESHOLD = 10L;

    public NumericLiteralChecker() {
        super("numeric-literal", "magic number in the source",
              ADVISORY, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_integer_constant) return;
        String raw = lit.getRawSignature();
        Long value = valueOf(raw);
        if (value == null) return;
        if (value < MAGIC_THRESHOLD && value > -MAGIC_THRESHOLD) return;
        flag(ctx, lit, "magic number: " + raw);
    }

    /** The value of an integer literal, or {@code null} when it cannot be read. */
    private static Long valueOf(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        int end = raw.length();
        int start = end;
        while (start > 0 && isSuffixCharacter(raw.charAt(start - 1))) start--;
        String digits = raw.substring(0, start);
        if (digits.isEmpty()) return null;
        try {
            if (digits.length() > 1 && (digits.charAt(0) == '0')
                    && (digits.charAt(1) == 'x' || digits.charAt(1) == 'X')) {
                return Long.parseLong(digits.substring(2), 16);
            }
            if (digits.length() > 1 && digits.charAt(0) == '0') {
                return Long.parseLong(digits.substring(1), 8);
            }
            return Long.parseLong(digits);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static boolean isSuffixCharacter(char c) {
        return c == 'u' || c == 'U' || c == 'l' || c == 'L';
    }
}
