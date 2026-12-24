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

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "directive-in-macro-arg".
 *
 * <p>Detects: a preprocessing directive token in the body of a
 * function-like macro - a hash that is followed by the name of a
 * directive such as {@code include} or {@code endif}.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.5: a preprocessing directive shall
 * not appear in a macro argument. A directive is resolved before the
 * macro is expanded, so a directive that reaches the macro as text is
 * never a directive - it is a piece of text that only looks like one,
 * and the reader cannot tell which of the two it is.</p>
 *
 * <p>The stringification of a parameter ({@code #x}) is not a
 * directive: the hash there is followed by the name of a parameter, not
 * by the name of a directive.</p>
 */
public final class DirectiveInMacroArgChecker extends AbstractStyleCheck {

    /** The names of the preprocessing directives. */
    private static final Set<String> DIRECTIVES = Set.of(
            "include", "define", "undef", "if", "ifdef", "ifndef", "else",
            "elif", "endif", "pragma", "error", "warning", "line");

    public DirectiveInMacroArgChecker() {
        super("directive-in-macro-arg",
              "preprocessing directive token inside a macro argument",
              REQUIRED, IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorFunctionStyleMacroDefinition macro)) {
            return;
        }
        String body = bodyOf(macro);
        String directive = directiveIn(body);
        if (directive == null) return;
        flag(ctx, node, "macro body holds the preprocessing directive '"
                + directive + "'");
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorFunctionStyleMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /**
     * The directive the body holds, or {@code null} when it holds none.
     *
     * <p>A pair of hashes is the token pasting operator and names no
     * directive, so only a single hash is looked at.</p>
     */
    private static String directiveIn(String body) {
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (c != '#') {
                i++;
                continue;
            }
            if (i + 1 < n && body.charAt(i + 1) == '#') {
                i += 2;
                continue;
            }
            int j = i + 1;
            while (j < n && Character.isWhitespace(body.charAt(j))) j++;
            int start = j;
            while (j < n && (Character.isLetter(body.charAt(j))
                    || body.charAt(j) == '_')) {
                j++;
            }
            String word = body.substring(start, j);
            if (DIRECTIVES.contains(word)) return word;
            i++;
        }
        return null;
    }
}
