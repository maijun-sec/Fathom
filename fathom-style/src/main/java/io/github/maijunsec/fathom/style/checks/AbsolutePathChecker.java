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

import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "absolute-path".
 *
 * <p>Detects: an absolute path written into the source.</p>
 *
 * <p>An absolute path names one file on one machine. The program that
 * opens it works on the machine it was built on and fails, or worse reads
 * the wrong file, on every other machine. A path built from a
 * configuration value or from the directory the program was started in
 * works everywhere.</p>
 *
 * <p>The predicate: a string literal whose text starts with a slash, with
 * a backslash-backslash (a UNC path), or with a drive letter followed by a
 * colon.</p>
 */
public final class AbsolutePathChecker extends AbstractStyleCheck {

    public AbsolutePathChecker() {
        super("absolute-path", "absolute path written into the source",
              REQUIRED, IASTLiteralExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTLiteralExpression literal)) return;
        if (literal.getKind() != IASTLiteralExpression.lk_string_literal) return;
        String text = stringValue(literal);
        if (text == null) return;
        if (!isAbsolute(text)) return;
        flag(ctx, literal, "absolute path written into the source: " + text);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the text is an absolute path. */
    private static boolean isAbsolute(String text) {
        if (text.isEmpty()) return false;
        if (text.charAt(0) == '/') return true;
        if (text.startsWith("\\\\")) return true;
        if (text.length() >= 2 && text.charAt(1) == ':'
                && Character.isLetter(text.charAt(0))) {
            return true;
        }
        return false;
    }

    /** The text of a string literal, without the quotes. */
    private static String stringValue(IASTLiteralExpression literal) {
        String raw = literal.getRawSignature();
        if (raw == null) return null;
        String text = raw.trim();
        if (text.length() >= 2 && text.charAt(0) == '"' && text.charAt(text.length() - 1) == '"') {
            return text.substring(1, text.length() - 1);
        }
        return text;
    }
}
