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

import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorIncludeStatement;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cstdio-mixed".
 *
 * <p>Detects: a translation unit that includes the C header {@code
 * <stdio.h>} and uses one of the standard C++ stream objects - {@code
 * std::cin}, {@code std::cout}, {@code std::cerr} or {@code std::clog}.</p>
 *
 * <p>Covered by MISRA C++:2023 rule 30.0.1 (Required): the C input/output
 * facilities and the C++ streams are two different interfaces to the same
 * devices, and a program that uses both has two sets of buffering and two
 * sets of error reporting.</p>
 *
 * <p>The finding is reported on the include directive.</p>
 */
public final class CStdioMixedChecker extends AbstractStyleCheck {

    /** The standard C++ stream objects the rule looks for. */
    private static final Set<String> CPP_STREAMS = Set.of(
            "std::cin", "std::cout", "std::cerr", "std::clog");

    /** The C header include the rule reports, {@code null} when there is none. */
    private IASTPreprocessorIncludeStatement stdioInclude;

    public CStdioMixedChecker() {
        super("cstdio-mixed", "C input/output mixed with C++ streams in the same file",
              REQUIRED, IASTPreprocessorIncludeStatement.class);
    }

    @Override
    public void init(StyleContext ctx) {
        stdioInclude = null;
        boolean usesStream = false;
        for (IASTIdExpression id : LibraryRuleSupport.collect(ctx.unit(), IASTIdExpression.class)) {
            if (CPP_STREAMS.contains(LibraryRuleSupport.rawName(id.getName()))) {
                usesStream = true;
                break;
            }
        }
        if (!usesStream) return;
        IASTPreprocessorIncludeStatement include =
                LibraryRuleSupport.includedHeaders(ctx.unit()).get("stdio.h");
        if (include != null) stdioInclude = include;
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTPreprocessorIncludeStatement inc)) return;
        if (inc != stdioInclude) return;
        flag(ctx, inc, "C input/output header mixed with the C++ streams in "
                + "the same translation unit");
    }
}
