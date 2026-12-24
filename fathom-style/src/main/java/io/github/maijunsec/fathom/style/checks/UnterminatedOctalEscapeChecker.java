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
 * Content-derived rule id: "unterminated-octal-escape".
 *
 * <p>Detects: an escape sequence in a character or string literal whose
 * numeric part is not terminated.</p>
 *
 * <p>The rule covers the family of numeric escapes:</p>
 * <ul>
 *   <li>an octal escape carries at most three digits, so a run of four
 *       digits leaves the last one outside the escape;</li>
 *   <li>a hexadecimal escape must be followed by at least one
 *       hexadecimal digit;</li>
 *   <li>a universal character name must be followed by exactly four
 *       hexadecimal digits, or exactly eight for the upper case
 *       form.</li>
 * </ul>
 *
 * <p>An escape that is not terminated this way reads as a different
 * character than the one the author meant.</p>
 */
public final class UnterminatedOctalEscapeChecker extends AbstractStyleCheck {

    public UnterminatedOctalEscapeChecker() {
        super("unterminated-octal-escape", "escape sequence without a terminating digit",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression lit)) return;
        int kind = lit.getKind();
        if (kind != IASTLiteralExpression.lk_char_constant
                && kind != IASTLiteralExpression.lk_string_literal) {
            return;
        }
        String raw = lit.getRawSignature();
        if (raw == null) return;
        String body = literalBody(raw);
        if (body == null) return;
        String problem = findProblem(body);
        if (problem == null) return;
        flag(ctx, lit, problem + ": " + raw);
    }

    /** The text between the quotes of a literal, without its prefix. */
    private static String literalBody(String raw) {
        int start = 0;
        if (raw.startsWith("u8")) {
            start = 2;
        } else if (raw.startsWith("u") || raw.startsWith("U") || raw.startsWith("L")) {
            start = 1;
        }
        if (start >= raw.length()) return null;
        char open = raw.charAt(start);
        if (open != '\'' && open != '"') return null;
        if (raw.length() < start + 2) return null;
        if (raw.charAt(raw.length() - 1) != open) return null;
        return raw.substring(start + 1, raw.length() - 1);
    }

    /** The first escape sequence of the body that is not terminated, or null. */
    private static String findProblem(String body) {
        int i = 0;
        while (i < body.length()) {
            if (body.charAt(i) != '\\') {
                i++;
                continue;
            }
            if (i + 1 >= body.length()) {
                return "escape sequence at the end of the literal";
            }
            char escape = body.charAt(i + 1);
            if (escape == 'x') {
                int j = i + 2;
                while (j < body.length() && isHexDigit(body.charAt(j))) j++;
                if (j == i + 2) {
                    return "hexadecimal escape without a hexadecimal digit";
                }
                i = j;
            } else if (escape == 'u' || escape == 'U') {
                int wanted = escape == 'u' ? 4 : 8;
                int j = i + 2;
                int digits = 0;
                while (j < body.length() && digits < wanted && isHexDigit(body.charAt(j))) {
                    j++;
                    digits++;
                }
                if (digits < wanted) {
                    return escape == 'u'
                            ? "universal character name with fewer than four hexadecimal digits"
                            : "universal character name with fewer than eight hexadecimal digits";
                }
                i = j;
            } else if (escape >= '0' && escape <= '7') {
                int j = i + 1;
                int digits = 0;
                while (j < body.length() && digits < 3
                        && body.charAt(j) >= '0' && body.charAt(j) <= '7') {
                    j++;
                    digits++;
                }
                if (j < body.length() && body.charAt(j) >= '0' && body.charAt(j) <= '7') {
                    return "octal escape with more than three digits";
                }
                i = j;
            } else {
                i += 2;
            }
        }
        return null;
    }

    private static boolean isHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
}
