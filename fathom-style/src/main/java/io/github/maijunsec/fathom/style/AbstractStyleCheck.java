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
package io.github.maijunsec.fathom.style;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.style.ast.AstDispatcher;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Base class for hand-written AST-only rule implementations.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstChecker.java}
 * plus the finding-emission helpers that in Plumb live on
 * {@code StyleContext#report}.</p>
 *
 * <p>A rule names its id, its name, its severity and the CDT node interfaces
 * it cares about, then implements {@link #visit}. The base class supplies the
 * {@link #flag} helpers that turn a node into a finding.</p>
 */
public abstract class AbstractStyleCheck extends StyleChecker {

    protected AbstractStyleCheck(String ruleId, String ruleName) {
        super(ruleId, ruleName);
    }

    protected AbstractStyleCheck(String ruleId, String ruleName,
                                 Finding.Severity severity) {
        super(ruleId, ruleName, severity);
    }

    protected AbstractStyleCheck(String ruleId, String ruleName,
                                 Finding.Severity severity,
                                 Class<? extends IASTNode>... nodeTypes) {
        super(ruleId, ruleName, severity, nodeTypes);
    }

    /** The rule's own view of a node. */
    @Override
    public abstract void visit(IASTNode node, StyleContext ctx);

    /**
     * Run this one rule over a translation unit.
     *
     * <p>Convenience for the test suite and for callers that hold a single
     * rule rather than the whole rule set.</p>
     */
    public final int run(IASTTranslationUnit tu, FindingReporter reporter) {
        return run(tu, reporter, null);
    }

    /**
     * Run this one rule over a translation unit, with the source text.
     *
     * @param tu       the translation unit
     * @param reporter where the findings go
     * @param source   the source text, or {@code null} when it is not available
     * @return the number of findings produced
     */
    public final int run(IASTTranslationUnit tu, FindingReporter reporter, String source) {
        StyleContext ctx = new StyleContext(tu, "<inline>", source);
        new AstDispatcher().register(this).run(ctx);
        int count = 0;
        for (Finding f : ctx.findings()) {
            reporter.report(f);
            count++;
        }
        return count;
    }
}
