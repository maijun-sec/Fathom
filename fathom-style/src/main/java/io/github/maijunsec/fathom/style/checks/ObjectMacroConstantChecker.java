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
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "object-macro-constant".
 *
 * <p>Detects: an object-like macro whose body is not a constant - a
 * replacement list that holds a name rather than a value.</p>
 *
 * <p>An object-like macro that stands for a constant can be used
 * wherever the constant is expected, and a reader who sees the name
 * learns the value. A macro whose body is another name has to be chased
 * before the reader learns anything at all, and the value it stands for
 * may change with the build.</p>
 */
public final class ObjectMacroConstantChecker extends AbstractStyleCheck {

    /** The names that stand for a value on their own. */
    private static final Set<String> CONSTANTS = Set.of(
            "true", "false", "nullptr", "sizeof", "alignof");

    public ObjectMacroConstantChecker() {
        super("object-macro-constant",
              "object-like macro whose body is not a constant",
              ADVISORY, IASTPreprocessorObjectStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorObjectStyleMacroDefinition macro)) return;
        // The parser's class for a function-like macro extends the class
        // for an object-like one, so the node reaches this rule as well.
        // Only the object-like macros belong here.
        if (node instanceof IASTPreprocessorFunctionStyleMacroDefinition) return;
        String body = bodyOf(macro);
        if (body.isBlank()) return;
        String text = bodyWithoutLiterals(body);
        String name = null;
        int i = 0;
        int n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            if (!Character.isLetter(c) && c != '_') {
                i++;
                continue;
            }
            int start = i;
            while (i < n && (Character.isLetterOrDigit(text.charAt(i))
                    || text.charAt(i) == '_')) {
                i++;
            }
            String word = text.substring(start, i);
            if (CONSTANTS.contains(word)) continue;
            name = word;
            break;
        }
        if (name == null) return;
        flag(ctx, node, "object-like macro whose body is not a constant: " + name);
    }

    /** The replacement list of the macro. */
    private static String bodyOf(IASTPreprocessorObjectStyleMacroDefinition macro) {
        try {
            String expansion = macro.getExpansion();
            return expansion == null ? "" : expansion;
        } catch (RuntimeException ex) {
            return "";
        }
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
