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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTDeleteExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "stdlib-alloc-used".
 *
 * <p>Detects: the use of the standard library's allocation facilities - a
 * call to {@code malloc}, {@code calloc}, {@code realloc} or {@code free},
 * or a {@code new} or {@code delete} expression.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.6.1 (Advisory): dynamic memory
 * should not be used, because the lifetime of the block is not visible in
 * the code that allocates it.</p>
 *
 * <p>The rule covers the allocation facilities only. The process functions
 * ({@code abort}, {@code exit}, {@code system}) and the string conversions
 * ({@code atoi}, {@code atof}) of the same header have their own rules, and
 * {@code strtol} is the recommended alternative to {@code atoi}, so a rule
 * about the use of the standard library must not report it.</p>
 *
 * <p>The predicate is the callee's name for the calls and the operator for
 * the allocation expressions, so a member function that happens to share a
 * name with a library function is not reported.</p>
 */
public final class StdlibAllocUsedChecker extends AbstractStyleCheck {

    /** The allocation routines of the standard library the rule reports. */
    private static final Set<String> ALLOCATORS = Set.of(
            "malloc", "calloc", "realloc", "free");

    public StdlibAllocUsedChecker() {
        super("stdlib-alloc-used", "standard library allocation facility used",
              ADVISORY, IASTFunctionCallExpression.class,
              ICPPASTNewExpression.class, ICPPASTDeleteExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTFunctionCallExpression call) {
            if (!LibraryRuleSupport.callsAny(call, ALLOCATORS)) return;
            flag(ctx, call, "standard library allocation facility used: "
                    + LibraryRuleSupport.calleeSimpleName(call) + "()");
            return;
        }
        if (node instanceof ICPPASTNewExpression) {
            flag(ctx, node, "dynamic memory allocated with new: the lifetime "
                    + "of the block is not visible in the code that allocates it");
            return;
        }
        if (node instanceof ICPPASTDeleteExpression) {
            flag(ctx, node, "dynamic memory released with delete: the lifetime "
                    + "of the block is not visible in the code that releases it");
        }
    }
}
