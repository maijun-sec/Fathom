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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionList;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "comma-operator".
 *
 * <p>Detects: the comma operator.</p>
 *
 * <p>The comma operator hides a second expression inside the first one:
 * the value of {@code f(), g()} is the value of {@code g()}, and the
 * evaluation order of the two calls is unspecified for the reader. Every
 * use of the operator is reported, whether it stands alone or hides a
 * second expression behind the first.</p>
 *
 * <p>The front end models the operator as a list of expressions rather
 * than as a binary expression, so the rule looks at that list. A binary
 * expression whose text holds a comma is the other shape the operator
 * can take, and is reported as well.</p>
 */
public final class CommaOperatorChecker extends AbstractStyleCheck {

    public CommaOperatorChecker() {
        super("comma-operator", "comma operator",
              REQUIRED, IASTBinaryExpression.class, IASTExpressionList.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTExpressionList list) {
            if (list.getExpressions().length < 2) return;
            flag(ctx, list, "comma operator used");
            return;
        }
        if (node instanceof IASTBinaryExpression bin) {
            if (!holdsComma(bin.getRawSignature())) return;
            flag(ctx, bin, "comma operator used");
        }
    }

    /** True when the text holds a comma outside of any bracket. */
    private static boolean holdsComma(String signature) {
        if (signature == null) return false;
        int depth = 0;
        for (int i = 0; i < signature.length(); i++) {
            char c = signature.charAt(i);
            if (c == '(' || c == '[') {
                depth++;
            } else if (c == ')' || c == ']') {
                depth--;
            } else if (c == ',' && depth == 0) {
                return true;
            }
        }
        return false;
    }
}
