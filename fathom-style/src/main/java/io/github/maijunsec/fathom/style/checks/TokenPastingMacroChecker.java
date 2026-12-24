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
 * Content-derived rule id: "token-pasting-macro".
 *
 * <p>Detects: the token pasting operator in a macro - a replacement list
 * that uses {@code ##}.</p>
 *
 * <p>Covers MISRA C++:2023 rule 19.3.1: the {@code #} and {@code ##}
 * operators should not be used. A pasted token is not a token of the
 * source, so the reader cannot tell what the macro expands to without
 * running the preprocessor over it, and the compiler reports the
 * pasting only where the macro is used.</p>
 */
public final class TokenPastingMacroChecker extends AbstractStyleCheck {

    public TokenPastingMacroChecker() {
        super("token-pasting-macro", "token pasting operator in a macro",
              ADVISORY,
              IASTPreprocessorFunctionStyleMacroDefinition.class,
              IASTPreprocessorObjectStyleMacroDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorMacroDefinition macro)) return;
        String body = bodyOf(macro);
        if (!body.contains("##")) return;
        flag(ctx, node, "macro uses the token pasting operator: " + nameOf(macro));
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

    /** The name of the macro. */
    private static String nameOf(IASTPreprocessorMacroDefinition macro) {
        try {
            return macro.getName() == null ? "" : macro.getName().toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }
}
