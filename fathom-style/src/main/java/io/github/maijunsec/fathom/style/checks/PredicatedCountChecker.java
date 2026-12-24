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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTLambdaExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "predicated-count".
 *
 * <p>Detects: a predicate that changes state that outlives the call, in the
 * place the predicate itself is written - a lambda, or the definition of the
 * function that is handed to the algorithm as a predicate.</p>
 *
 * <p>Such a predicate does not decide anything: the algorithm runs it once
 * per element, and every run changes the state the next run reads, so the
 * answer the algorithm gets depends on how often the predicate ran. The
 * defect belongs to the predicate, so the finding is reported there and not
 * on the call that carries it.</p>
 *
 * <p>The predicate is the body of the predicate itself: it has to write to a
 * variable the predicate does not own - a global, a static or a variable the
 * predicate captured by reference - or to call something that does. A
 * predicate that only touches its own parameters and its own local variables
 * keeps to itself and is not reported.</p>
 *
 * <p>The finding is reported on the predicate.</p>
 */
public final class PredicatedCountChecker extends AbstractStyleCheck {

    /** The uses of a predicate that changes state that outlives the call. */
    private List<PredicateSideEffect.Site> sites = List.of();

    public PredicatedCountChecker() {
        super("predicated-count",
              "predicate that changes state that outlives the call",
              REQUIRED, IASTFunctionDefinition.class, ICPPASTLambdaExpression.class);
    }

    @Override
    public void init(StyleContext ctx) {
        sites = PredicateSideEffect.sites(ctx.unit());
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        for (PredicateSideEffect.Site site : sites) {
            if (site.predicate() != node) continue;
            flag(ctx, node, "the predicate changes state that outlives the "
                    + "call: every run of it reads the state the run before it "
                    + "left behind");
            return;
        }
    }
}
