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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTFunctionStyleMacroParameter;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorFunctionStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "macro-param-not-parenthesised".
 *
 * <p>Detects: a macro parameter that the replacement list uses without
 * parentheses around it.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.4: a macro parameter shall be
 * parenthesised. In {@code #define ADD(a, b) a + b} the call
 * {@code ADD(1, 2) * 3} expands to {@code 1 + 2 * 3}, which is not what
 * the caller wrote; the parentheses are what keeps the argument an
 * argument.</p>
 */
public final class MacroParamNotParenthesisedChecker extends AbstractStyleCheck {

    public MacroParamNotParenthesisedChecker() {
        super("macro-param-not-parenthesised",
              "macro parameter used without parentheses",
              REQUIRED, IASTPreprocessorFunctionStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorFunctionStyleMacroDefinition macro)) {
            return;
        }
        String body = bodyOf(macro);
        if (body.isBlank()) return;
        for (String parameter : parametersOf(macro)) {
            if (isParenthesisedEverywhere(body, parameter)) continue;
            flag(ctx, node, "macro parameter used without parentheses: "
                    + parameter);
            return;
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
    private static List<String> parametersOf(
            IASTPreprocessorFunctionStyleMacroDefinition macro) {
        List<String> names = new ArrayList<>();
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
     * Whether every use of the parameter stands between parentheses.
     *
     * <p>A use is parenthesised when an opening bracket stands right
     * before it and a closing bracket right after it. The brackets have
     * to belong to the replacement list, so only the body is searched -
     * the parameter list of the macro is not part of it.</p>
     */
    private static boolean isParenthesisedEverywhere(String body, String parameter) {
        boolean seen = false;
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
            if (!body.substring(start, i).equals(parameter)) continue;
            seen = true;
            if (!isParenthesised(body, start, i)) return false;
        }
        return seen;
    }

    /** Whether the use that runs from {@code start} to {@code end} is bracketed. */
    private static boolean isParenthesised(String body, int start, int end) {
        int before = start - 1;
        while (before >= 0 && Character.isWhitespace(body.charAt(before))) before--;
        if (before < 0 || body.charAt(before) != '(') return false;
        int after = end;
        while (after < body.length() && Character.isWhitespace(body.charAt(after))) {
            after++;
        }
        return after < body.length() && body.charAt(after) == ')';
    }
}
