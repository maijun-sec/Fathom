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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "predicated-count".
 *
 * <p>Detects: a call to {@code std::count_if} whose predicate is a lambda
 * that returns a constant {@code true}.</p>
 *
 * <p>Such a predicate does not discriminate: the call counts every element
 * of the range, so the code says "count the elements that match" while it
 * means "count the elements".</p>
 *
 * <p>The predicate is the shape of the lambda: its body has to be a single
 * return of the literal {@code true}. A lambda that returns the value of a
 * variable, or that has more than one statement, is not reported.</p>
 *
 * <p>The finding is reported on the call.</p>
 */
public final class PredicatedCountChecker extends AbstractStyleCheck {

    public PredicatedCountChecker() {
        super("predicated-count", "count_if with a predicate that always returns true",
              REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsStd(call, "count_if")) return;
        if (!LibraryRuleSupport.hasConstantTruePredicate(call)) return;
        flag(ctx, call, "std::count_if() with a predicate that always returns "
                + "true: the call counts every element");
    }
}
