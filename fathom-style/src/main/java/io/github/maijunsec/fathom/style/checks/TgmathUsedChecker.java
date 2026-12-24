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
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "tgmath-used".
 *
 * <p>Detects: the inclusion of the standard type-generic math header -
 * {@code <tgmath.h>} or its C++ spelling {@code <ctgmath>}.</p>
 *
 * <p>The header dispatches a mathematical function on the type of its
 * arguments, so the same call means a different thing for a float and for a
 * double, and the result of the call depends on an overload resolution that
 * the reader has to redo.</p>
 *
 * <p>The finding is reported on the include directive itself.</p>
 */
public final class TgmathUsedChecker extends AbstractStyleCheck {

    /** The tgmath include the rule reports, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement tgmathInclude;

    public TgmathUsedChecker() {
        super("tgmath-used", "standard type-generic math header used",
              ADVISORY, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        tgmathInclude = null;
        for (java.util.Map.Entry<String, IASTPreprocessorIncludeStatement> entry
                : LibraryRuleSupport.includedHeaders(ctx.unit()).entrySet()) {
            if (LibraryRuleSupport.TGMATH_HEADERS.contains(entry.getKey())) {
                tgmathInclude = entry.getValue();
                return;
            }
        }
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement inc)) return;
        if (inc != tgmathInclude) return;
        flag(ctx, inc, "standard type-generic math header included: the "
                + "function is chosen by the type of the arguments");
    }
}
