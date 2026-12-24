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
 * Content-derived rule id: "multi-char-literal".
 *
 * <p>Detects: a character constant that holds more than one character, for
 * example {@code 'ab'}. Such a constant has an implementation-defined
 * value, so the code that uses it means something the reader cannot see.</p>
 *
 * <p>An escape sequence counts as one character, so {@code '\n'} and
 * {@code '\x41'} are single-character constants and are not reported.</p>
 */
public final class MultiCharLiteralChecker extends AbstractStyleCheck {

    public MultiCharLiteralChecker() {
        super("multi-char-literal", "multi-character character constant",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        if (lit.getKind() != IASTLiteralExpression.lk_char_constant) return;
        String raw = lit.getRawSignature();
        if (raw == null) return;
        String body = characterBody(raw);
        if (body == null) return;
        if (countCharacters(body) < 2) return;
        flag(ctx, lit, "multi-character constant: " + raw);
    }

    /** The text between the quotes of a character literal, without its prefix. */
    private static String characterBody(String raw) {
        int start = 0;
        if (raw.startsWith("u8")) {
            start = 2;
        } else if (raw.startsWith("u") || raw.startsWith("U") || raw.startsWith("L")) {
            start = 1;
        }
        if (start >= raw.length() || raw.charAt(start) != '\'') return null;
        if (raw.length() < start + 2) return null;
        if (raw.charAt(raw.length() - 1) != '\'') return null;
        return raw.substring(start + 1, raw.length() - 1);
    }

    /** The number of characters a literal body denotes; an escape counts as one. */
    private static int countCharacters(String body) {
        int count = 0;
        int i = 0;
        while (i < body.length()) {
            if (body.charAt(i) != '\\' || i + 1 >= body.length()) {
                i++;
                count++;
                continue;
            }
            char escape = body.charAt(i + 1);
            i += 2;
            if (escape == 'x') {
                while (i < body.length() && isHexDigit(body.charAt(i))) i++;
            } else if (escape == 'u' || escape == 'U') {
                int wanted = escape == 'u' ? 4 : 8;
                int digits = 0;
                while (i < body.length() && digits < wanted && isHexDigit(body.charAt(i))) {
                    i++;
                    digits++;
                }
            } else if (escape >= '0' && escape <= '7') {
                int digits = 1;
                while (i < body.length() && digits < 3
                        && body.charAt(i) >= '0' && body.charAt(i) <= '7') {
                    i++;
                    digits++;
                }
            }
            count++;
        }
        return count;
    }

    private static boolean isHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
}
