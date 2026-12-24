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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTFunctionStyleMacroParameter;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "macro-function-side-effect".
 *
 * <p>Detects: a function-like macro whose body has a side effect - a call
 * to something other than one of the macro's own parameters, an assignment
 * or an increment in the replacement list.</p>
 *
 * <p>The parameters of the macro are not calls: they are the values the
 * caller passes in. A call to any other function does the work at every
 * place the macro is used, which the name of the macro does not say.</p>
 */
public final class MacroFunctionSideEffectChecker extends AbstractStyleCheck {

    /** The keywords that look like a call but do not have one. */
    private static final Set<String> NOT_A_CALL = Set.of(
            "sizeof", "alignof", "decltype", "typeid", "new", "delete",
            "throw", "static_cast", "dynamic_cast", "const_cast",
            "reinterpret_cast", "if", "else", "for", "while", "do", "switch",
            "return", "case", "default", "break", "continue", "goto", "defined");

    public MacroFunctionSideEffectChecker() {
        super("macro-function-side-effect",
              "function-like macro whose body has a side effect",
              REQUIRED, IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorFunctionStyleMacroDefinition macro)) {
            return;
        }
        String body = bodyOf(macro);
        if (body.isBlank()) return;
        String text = bodyWithoutLiterals(body);
        if (hasCall(text, parametersOf(macro))) {
            flag(ctx, node, "function-like macro with a side effect (a call): "
                    + macro.getName());
            return;
        }
        if (hasAssignment(text)) {
            flag(ctx, node, "function-like macro with a side effect (an "
                    + "assignment): " + macro.getName());
        }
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

    /** The names of the macro's own parameters. */
    private static Set<String> parametersOf(
            IASTPreprocessorFunctionStyleMacroDefinition macro) {
        Set<String> names = new HashSet<>();
        try {
            IASTFunctionStyleMacroParameter[] parameters = macro.getParameters();
            if (parameters == null) return names;
            for (IASTFunctionStyleMacroParameter parameter : parameters) {
                if (parameter == null) continue;
                String name = parameter.getParameter();
                if (name != null && !name.isBlank()) names.add(name);
            }
        } catch (RuntimeException ex) {
            return names;
        }
        return names;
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

    /** Whether the body calls a function that is not a parameter. */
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
