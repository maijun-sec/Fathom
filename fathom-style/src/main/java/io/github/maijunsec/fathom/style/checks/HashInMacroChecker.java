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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "hash-in-macro".
 *
 * <p>Detects: the stringification operator in a macro - a replacement
 * list that uses {@code #} in front of a parameter.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.1: the {@code #} and {@code ##}
 * operators should not be used. A stringified parameter is turned into
 * its own text rather than into its value, so the macro expands into
 * something the caller cannot predict from the call site.</p>
 *
 * <p>The pair of hashes is the token pasting operator and belongs to
 * another rule; only a hash that stands on its own is reported here.</p>
 */
public final class HashInMacroChecker extends AbstractStyleCheck {

    public HashInMacroChecker() {
        super("hash-in-macro", "stringification operator in a macro",
              ADVISORY,
              IASTPreprocessorFunctionStyleMacroDefinition.class,
              IASTPreprocessorObjectStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition macro)) return;
        String body = bodyOf(macro);
        if (!hasStringification(body)) return;
        flag(ctx, node, "macro uses the stringification operator");
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /**
     * Whether the body uses the stringification operator.
     *
     * <p>A hash that stands next to another hash is the token pasting
     * operator and does not count. A hash inside a string or a character
     * literal is text and does not count either.</p>
     */
    private static boolean hasStringification(String body) {
        String text = bodyWithoutLiterals(body);
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) != '#') continue;
            if (i + 1 < text.length() && text.charAt(i + 1) == '#') {
                i++;
                continue;
            }
            if (i > 0 && text.charAt(i - 1) == '#') continue;
            return true;
        }
        return false;
    }

    /**
     * The body with the string and character literals blanked out.
     *
     * <p>The literals are replaced by spaces of the same length, so the
     * positions of the remaining text do not change.</p>
     */
    private static String bodyWithoutLiterals(String body) {
        char[] out = body.toCharArray();
        int i = 0;
        int n = out.length;
        while (i < n) {
            char c = out[i];
            if (c != '"' && c != '\'') {
                i++;
                continue;
            }
            char quote = c;
            out[i] = ' ';
            i++;
            while (i < n) {
                char d = out[i];
                if (d == '\\' && i + 1 < n) {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    i += 2;
                    continue;
                }
                out[i] = ' ';
                i++;
                if (d == quote) break;
            }
        }
        return new String(out);
    }
}
