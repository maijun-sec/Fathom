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
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorElifStatement;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIfStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "if-expression-not-zero-or-one".
 *
 * <p>Detects: a controlling expression of an {@code #if} or an
 * {@code #elif} that is not {@code 0} or {@code 1}.</p>
 *
 * <p>The controlling expression of a conditional-compilation directive
 * is an integer expression, so {@code #if FEATURE} reads as "the value of
 * FEATURE is not zero" - a test of the macro rather than of a condition.
 * Writing {@code #if 1} or {@code #if 0} says the same thing without
 * leaving the reader to work out what the macro stands for, and a
 * feature switch that is meant to be on can be turned off by the value
 * of an unrelated macro.</p>
 *
 * <p>The expression is judged by its text; it is not evaluated. A
 * {@code defined} test is accepted as well: it can only ever be 0 or 1,
 * so the reader does not have to know the macro.</p>
 */
public final class IfExpressionNotZeroOrOneChecker extends AbstractStyleCheck {

    public IfExpressionNotZeroOrOneChecker() {
        super("if-expression-not-zero-or-one",
              "controlling expression of a conditional directive that is not 0 or 1",
              ADVISORY,
              IASTPreprocessorIfStatement.class,
              IASTPreprocessorElifStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        String expression = expressionOf(node);
        if (expression == null) return;
        String text = expression.trim();
        if (text.isEmpty()) return;
        if ("0".equals(text) || "1".equals(text)) return;
        if (isDefinedTest(text)) return;
        flag(ctx, node, "controlling expression is neither 0 nor 1: " + text);
    }

    /** The controlling expression of the directive, or {@code null}. */
    private static String expressionOf(IASTNode node) {
        try {
            char[] condition = null;
            if (node instanceof IASTPreprocessorIfStatement conditional) {
                condition = conditional.getCondition();
            } else if (node instanceof IASTPreprocessorElifStatement conditional) {
                condition = conditional.getCondition();
            }
            return condition == null ? null : new String(condition);
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * Whether the expression is a {@code defined} test.
     *
     * <p>A {@code defined} test, with or without the negation, is 0 or 1
     * by construction.</p>
     */
    private static boolean isDefinedTest(String text) {
        String rest = text;
        if (rest.startsWith("!")) rest = rest.substring(1).trim();
        if (!rest.startsWith("defined")) return false;
        rest = rest.substring("defined".length()).trim();
        if (rest.startsWith("(")) {
            rest = rest.substring(1).trim();
            return rest.endsWith(")") && isIdentifier(rest.substring(0,
                    rest.length() - 1).trim());
        }
        return isIdentifier(rest);
    }

    /** Whether the text is a single identifier. */
    private static boolean isIdentifier(String text) {
        if (text.isEmpty()) return false;
        char first = text.charAt(0);
        if (!Character.isLetter(first) && first != '_') return false;
        for (int i = 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }
}
