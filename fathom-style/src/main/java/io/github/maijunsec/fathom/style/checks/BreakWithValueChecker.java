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

import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTProblemStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "break-with-value".
 *
 * <p>Detects: a break statement that carries a value.</p>
 *
 * <p>C and C++ have no valued break: {@code break 5;} is a syntax error.
 * The C++ front end of the analysis engine reports such a construct as a
 * problem statement rather than as a break statement, so the rule looks at
 * both: a break statement that owns an operand, and a problem statement
 * whose text is a break with something after the keyword.</p>
 */
public final class BreakWithValueChecker extends AbstractStyleCheck {

    public BreakWithValueChecker() {
        super("break-with-value", "break statement with a value",
              REQUIRED, IASTBreakStatement.class, IASTProblemStatement.class);
    }

    /** The short name of the rule, as used in the logs. */
    @Override
    public String name() {
        return ruleId();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTBreakStatement brk) {
            // A well formed break owns no children; an operand means a value.
            if (brk.getChildren().length == 0) return;
            flag(ctx, brk, "break statement carries a value");
            return;
        }
        if (node instanceof IASTProblemStatement problem) {
            if (!carriesValue(problem.getRawSignature())) return;
            flag(ctx, problem, "break statement carries a value");
        }
    }

    /** True when the text is a break followed by something other than ';'. */
    private static boolean carriesValue(String signature) {
        if (signature == null) return false;
        String text = signature.trim();
        if (!text.startsWith("break")) return false;
        String rest = text.substring("break".length()).trim();
        if (rest.startsWith(";")) {
            rest = rest.substring(1).trim();
        }
        return !rest.isEmpty();
    }
}
