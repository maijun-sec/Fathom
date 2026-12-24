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
import io.github.maijunsec.fathom.style.ast.AbstractAstChecker;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstDispatcher;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * The base class every AST rule implementation extends.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstChecker.java},
 * adapted to the Eclipse CDT AST: the Plumb original dispatches on the
 * concrete JavaParser node class, the Fathom port dispatches on the public
 * CDT interface a rule declares interest in.</p>
 *
 * <p>The class lives in this package (rather than in
 * {@code io.github.maijunsec.fathom.style.ast}) so the rule implementations keep the package
 * and the file names the rule catalogue already refers to.</p>
 *
 * <h2>Rule id convention</h2>
 * <p>Rule ids are content-derived, lowercase and dash-separated
 * ({@code "octal-constant"}). They are stable across versions and carry no
 * standards classification: the mapping from a content id to the standards
 * it belongs to lives in an external configuration file and is applied by the
 * rule set's enrichment step, so adding a standard never touches a rule's
 * source.</p>
 */
public abstract class StyleChecker extends AbstractAstChecker {

    protected StyleChecker(String ruleId, String ruleName) {
        this(ruleId, ruleName, REQUIRED);
    }

    protected StyleChecker(String ruleId, String ruleName, Finding.Severity severity) {
        super(ruleId, ruleName, severity);
    }

    protected StyleChecker(String ruleId, String ruleName, Finding.Severity severity,
                           Class<? extends IASTNode>... nodeTypes) {
        super(ruleId, ruleName, severity, nodeTypes);
    }

    /**
     * The rule's own view of a node.
     *
     * <p>Each implementation narrows the node itself (with {@code instanceof}
     * or a cast) and reports through {@link #flag}.</p>
     */
    @Override
    public abstract void visit(IASTNode node, StyleContext ctx);

    /**
     * The legacy single-checker entry point: run this one rule over a
     * translation unit and report the findings.
     *
     * <p>Kept so a caller that holds a single rule does not have to build a
     * dispatcher. The rule set ({@code AstRuleSet}) is the normal path.</p>
     */
    public final void check(IASTTranslationUnit tu, FindingReporter reporter) {
        check(tu, reporter, null);
    }

    /**
     * The legacy single-checker entry point, with the source text.
     *
     * @param tu       the translation unit
     * @param reporter where the findings go
     * @param source   the source text, or {@code null} when it is not available
     */
    public final void check(IASTTranslationUnit tu, FindingReporter reporter, String source) {
        if (tu == null) throw new IllegalArgumentException("tu is null");
        if (reporter == null) throw new IllegalArgumentException("reporter is null");
        StyleContext ctx = new StyleContext(tu, "<inline>", source);
        new AstDispatcher().register(this).run(ctx);
        for (Finding f : ctx.findings()) {
            reporter.report(f);
        }
    }

    /** The checker this rule is, as the interface the registry sees. */
    public final AstChecker asChecker() { return this; }
}
