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

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "predicated-find".
 *
 * <p>Detects: the expression inside a predicate that changes state that
 * outlives the call - the assignment, the increment or the call that writes
 * to state the predicate does not own.</p>
 *
 * <p>An algorithm runs its predicate once per element, and every run of such
 * an expression changes the state the next run reads, so the answer the
 * algorithm gets depends on how often the predicate ran. The defect is the
 * expression, so the finding is reported there: it names the line that has
 * to change.</p>
 *
 * <p>The predicate is the body of the predicate itself: the expression has
 * to write to a variable the predicate does not own - a global, a static or
 * a variable the predicate captured by reference - or to call something that
 * does. A predicate that only touches its own parameters and its own local
 * variables keeps to itself and is not reported.</p>
 *
 * <p>The finding is reported on the expression that changes the state.</p>
 */
public final class PredicatedFindChecker extends AbstractStyleCheck {

    /** The uses of a predicate that changes state that outlives the call. */
    private List<PredicateSideEffect.Site> sites = List.of();

    public PredicatedFindChecker() {
        super("predicated-find",
              "expression in a predicate that changes state that outlives the call",
              REQUIRED, IASTBinaryExpression.class, IASTUnaryExpression.class,
              IASTFunctionCallExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        sites = PredicateSideEffect.sites(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        for (PredicateSideEffect.Site site : sites) {
            if (site.effect() != node) continue;
            flag(ctx, node, "this expression changes state that outlives the "
                    + "predicate: the algorithm that runs the predicate gets a "
                    + "different answer every time it runs");
            return;
        }
    }
}
