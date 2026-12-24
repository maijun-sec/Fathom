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
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorMacroDefinition;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorObjectStyleMacroDefinition;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "macro-hiding-control-flow".
 *
 * <p>Detects: a macro whose body hides control flow - a replacement list
 * that holds a branching or a jump keyword.</p>
 *
 * <p>A macro that expands to a statement sequence changes the shape of
 * the code around it: the reader sees a name where the branches are, and
 * the branch that is live depends on the argument the caller passed. A
 * debugger, a coverage report and a reader all have to expand the macro
 * before they can say which path the code takes.</p>
 */
public final class MacroHidingControlFlowChecker extends AbstractStyleCheck {

    /** The keywords that steer the execution through the code. */
    private static final Set<String> CONTROL_FLOW = Set.of(
            "if", "else", "for", "while", "do", "switch", "case", "default",
            "break", "continue", "goto", "return", "try", "catch", "throw");

    public MacroHidingControlFlowChecker() {
        super("macro-hiding-control-flow", "macro whose body hides control flow",
              REQUIRED,
              IASTPreprocessorFunctionStyleMacroDefinition.class,
              IASTPreprocessorObjectStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition macro)) return;
        String body = bodyOf(macro);
        if (body.isBlank()) return;
        String keyword = keywordIn(body);
        if (keyword == null) return;
        flag(ctx, node, "macro hides control flow (the body holds '" + keyword
                + "')");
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

    /** The first control-flow keyword in the body, or {@code null}. */
    private static String keywordIn(String body) {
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
            if (CONTROL_FLOW.contains(word)) return word;
        }
        return null;
    }
}
