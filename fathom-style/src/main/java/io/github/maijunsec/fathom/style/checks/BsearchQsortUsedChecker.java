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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "bsearch-qsort-used".
 *
 * <p>Detects: a call to {@code bsearch} or {@code qsort}.</p>
 *
 * <p>Both functions take a function pointer and, for {@code bsearch}, a
 * pointer to the element that was found, so the comparison the library
 * performs is not visible where the result is used, and neither function
 * reports a failure.</p>
 *
 * <p>The predicate is the callee's name, so a member function that happens
 * to share a name with a library function is not reported.</p>
 */
public final class BsearchQsortUsedChecker extends AbstractStyleCheck {

    /** The search and sort routines the rule reports. */
    private static final Set<String> ROUTINES = Set.of("bsearch", "qsort");

    public BsearchQsortUsedChecker() {
        super("bsearch-qsort-used", "library search or sort routine used",
              ADVISORY, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        if (!LibraryRuleSupport.callsAny(call, ROUTINES)) return;
        flag(ctx, call, "library search or sort routine used: "
                + LibraryRuleSupport.calleeSimpleName(call) + "()");
    }
}
