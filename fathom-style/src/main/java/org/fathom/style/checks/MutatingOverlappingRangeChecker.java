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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTRangeBasedForStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "mutating-overlapping-range".
 *
 * <p>Detects: a mutating algorithm applied to a container that is also the
 * range of an enclosing range-based for loop in the same function.</p>
 *
 * <p>The mutating algorithms are {@code sort}, {@code reverse},
 * {@code rotate}, {@code shuffle}, {@code partial_sort}, {@code unique},
 * {@code remove} and {@code remove_if}. They move the elements of the range
 * they are given, so the loop continues over a range whose elements have
 * moved underneath it and the loop visits an element twice or not at all.</p>
 *
 * <p>The predicate is the relation between the two sites in the same
 * function: the algorithm's arguments have to mention the container the
 * enclosing loop ranges over.</p>
 *
 * <p>The finding is reported on the mutating call.</p>
 */
public final class MutatingOverlappingRangeChecker extends AbstractStyleCheck {

    /** The algorithms that move the elements of the range they are given. */
    private static final Set<String> MUTATING_ALGORITHMS = Set.of(
            "sort", "reverse", "rotate", "shuffle", "partial_sort",
            "unique", "remove", "remove_if");

    public MutatingOverlappingRangeChecker() {
        super("mutating-overlapping-range", "mutating algorithm applied to the range of an enclosing loop",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;

        for (ICPPASTRangeBasedForStatement loop
                : LibraryRuleSupport.collect(function, ICPPASTRangeBasedForStatement.class)) {
            String container = rangeContainer(loop);
            if (container.isEmpty()) continue;
            IASTFunctionCallExpression mutation = findMutation(loop.getBody(), container);
            if (mutation == null) continue;
            flag(ctx, mutation, "the mutating algorithm "
                    + LibraryRuleSupport.calleeSimpleName(mutation)
                    + "() is applied to '" + container
                    + "', which is also the range of the enclosing loop");
        }
    }

    /** The name of the container the loop ranges over, "" when it is not a simple name. */
    private static String rangeContainer(ICPPASTRangeBasedForStatement loop) {
        IASTExpression range = LibraryRuleSupport.expressionOf(loop.getInitializerClause());
        if (!(range instanceof IASTIdExpression id)) return "";
        return LibraryRuleSupport.rawName(id.getName());
    }

    /** The mutating call on the container, {@code null} when the body holds none. */
    private static IASTFunctionCallExpression findMutation(IASTNode body, String container) {
        for (IASTFunctionCallExpression call
                : LibraryRuleSupport.collect(body, IASTFunctionCallExpression.class)) {
            String name = LibraryRuleSupport.calleeSimpleName(call);
            if (!MUTATING_ALGORITHMS.contains(name)) continue;
            for (IASTExpression argument : LibraryRuleSupport.callArguments(call)) {
                if (LibraryRuleSupport.mentions(argument, container)) return call;
            }
        }
        return null;
    }
}
