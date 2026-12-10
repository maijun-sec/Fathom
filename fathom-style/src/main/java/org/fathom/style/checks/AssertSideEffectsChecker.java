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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "assert-side-effects".
 *
 * <p>Detects: an {@code assert(...)} call whose argument contains a function
 * call - the classic {@code assert(p = next())}, where the assignment and the
 * call only happen when the assertion holds.</p>
 *
 * <p>The predicate is the argument's shape: a call inside the argument means
 * the assertion has a side effect, and the side effect disappears together
 * with the assertion in a build that defines {@code NDEBUG}.</p>
 *
 * <p>The finding is reported on the assertion call.</p>
 */
public final class AssertSideEffectsChecker extends AbstractStyleCheck {

    public AssertSideEffectsChecker() {
        super("assert-side-effects", "assert whose argument has a side effect",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.calls(call, "assert")) return;
        for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
            if (LibraryRuleSupport.containsCall(argument)) {
                flag(ctx, call, "assert() argument contains a function call: "
                        + "the side effect disappears with the assertion");
                return;
            }
        }
    }
}
