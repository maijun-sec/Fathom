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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "predicated-foreach".
 *
 * <p>Detects: a range-based for loop whose container is changed inside the
 * loop body - the container is pushed to, inserted into, erased from,
 * cleared, resized, sorted or reserved.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 28.6.4 (Required): the loop continues
 * over a container whose size or order the body changes, so it visits an
 * element twice, skips one, or iterates past the end.</p>
 *
 * <p>The finding is reported on the mutating call.</p>
 */
public final class PredicatedForeachChecker extends AbstractStyleCheck {

    public PredicatedForeachChecker() {
        super("predicated-foreach", "range-based loop over a container the body changes",
              REQUIRED, ICPPASTRangeBasedForStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTRangeBasedForStatement loop)) return;
        IASTNode mutation = LibraryRuleSupport.findContainerMutation(loop);
        if (mutation == null) return;
        flag(ctx, mutation, "the container of the range-based loop is changed "
                + "inside the loop body");
    }
}
