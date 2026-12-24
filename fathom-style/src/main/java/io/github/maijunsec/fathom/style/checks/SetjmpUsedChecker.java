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

import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "setjmp-used".
 *
 * <p>Detects: the use of the standard non-local jump - the
 * {@code setjmp} / {@code longjmp} pair of {@code <setjmp.h>} or its C++
 * spelling {@code <csetjmp>}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 21.10.2 (Required): a non-local jump
 * leaves the function without running the destructors of the objects it
 * owns, so the program reaches a state no C++ code can describe.</p>
 *
 * <p>The finding sits on the call that jumps, not on the include that
 * brings the facility in: the include says the facility is available, the
 * call is the place the program takes it. A file that includes the header
 * and never calls it is reported on the include, because then the include
 * is the only thing there is to report.</p>
 *
 * <p>The call is the one the parser built. A parser that reads
 * {@code setjmp(env)} as a declaration - which is what it does when
 * {@code env} is not a name it knows - leaves the jump without a call
 * around it, and then the include is what the file is reported on.</p>
 */
public final class SetjmpUsedChecker extends AbstractStyleCheck {

    /** The setjmp include the rule is about, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement setjmpInclude;

    /** Whether the rule has reported already. */
    private boolean reported;

    public SetjmpUsedChecker() {
        super("setjmp-used", "standard non-local jump used",
              REQUIRED, IASTFunctionCallExpression.class,
              IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        setjmpInclude = null;
        reported = false;
        for (java.util.Map.Entry<String, IASTPreprocessorIncludeStatement> entry
                : LibraryRuleSupport.includedHeaders(ctx.unit()).entrySet()) {
            if (LibraryRuleSupport.SETJMP_HEADERS.contains(entry.getKey())) {
                setjmpInclude = entry.getValue();
                return;
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (setjmpInclude == null || reported) return;
        if (node instanceof IASTFunctionCallExpression call) {
            String name = LibraryRuleSupport.calleeSimpleName(call);
            if (!name.equals("setjmp") && !name.equals("longjmp")) return;
            reported = true;
            flag(ctx, call, "standard non-local jump used: the jump leaves the "
                    + "function without running its destructors");
            return;
        }
        if (node instanceof IASTPreprocessorIncludeStatement inc) {
            if (inc != setjmpInclude) return;
            reported = true;
            flag(ctx, inc, "standard non-local jump header included: the jump "
                    + "leaves the function without running its destructors");
        }
    }
}
