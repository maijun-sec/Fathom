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
 * Content-derived rule id: "macro-with-side-effects".
 *
 * <p>Detects: an object-like macro whose body has a side effect - a call,
 * an assignment or an increment in the replacement list.</p>
 *
 * <p>The body of an object-like macro is pasted wherever the macro is
 * named, and the name says nothing about what the paste does. A macro
 * whose body calls a function or writes a variable therefore hides an
 * effect in what the reader reads as a constant.</p>
 */
public final class MacroWithSideEffectsChecker extends AbstractStyleCheck {

    /** The keywords that look like a call but do not have one. */
    private static final Set<String> NOT_A_CALL = Set.of(
            "sizeof", "alignof", "decltype", "typeid", "new", "delete",
            "throw", "static_cast", "dynamic_cast", "const_cast",
            "reinterpret_cast", "if", "else", "for", "while", "do", "switch",
            "return", "case", "default", "break", "continue", "goto", "defined");

    public MacroWithSideEffectsChecker() {
        super("macro-with-side-effects",
              "object-like macro whose body has a side effect",
              REQUIRED, IASTPreprocessorObjectStyleMacroDefinition.class);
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
        if (hasCall(text, Set.of())) {
            flag(ctx, node, "object-like macro with a side effect (a call): "
                    + macro.getName());
            return;
        }
        if (hasAssignment(text)) {
            flag(ctx, node, "object-like macro with a side effect (an "
                    + "assignment): " + macro.getName());
        }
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

    /** Whether the body calls a function. */
    private static boolean hasCall(String body, Set<String> excluded) {
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (!Character.isLetter(c) && c != '_') {
                i++;
                continue;
            }
            int start = i;
            while (i < n && (Character.isLetterOrDigit(body.charAt(i))
                    || body.charAt(i) == '_')) {
                i++;
            }
            String word = body.substring(start, i);
            if (excluded.contains(word) || NOT_A_CALL.contains(word)) continue;
            int j = i;
            while (j < n && Character.isWhitespace(body.charAt(j))) j++;
            if (j < n && body.charAt(j) == '(') return true;
        }
        return false;
    }

    /** Whether the body assigns or increments. */
    private static boolean hasAssignment(String body) {
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c == '+' || c == '-') {
                if (i + 1 < body.length() && body.charAt(i + 1) == c) return true;
                continue;
            }
            if (c != '=') continue;
            char previous = i > 0 ? body.charAt(i - 1) : ' ';
            char next = i + 1 < body.length() ? body.charAt(i + 1) : ' ';
            if (previous == '=' || previous == '!' || previous == '<' || previous == '>') {
                continue;
            }
            if (next == '=') continue;
            return true;
        }
        return false;
    }
}
