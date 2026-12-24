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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;
import io.github.maijunsec.fathom.style.ast.AstDispatcher;

/**
 * Entry point for the fathom-style pipeline.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstDispatcher.java}:
 * the runner keeps the ordered list of rules and dispatches a translation
 * unit to each of them, but the dispatch is now a <em>single</em> walk - one
 * traversal of the AST feeds every rule, instead of one traversal per rule.
 * For a rule set of three hundred rules over a file of a thousand nodes,
 * that is the difference between three hundred thousand node visits and one
 * thousand.</p>
 *
 * <p>Usage:</p>
 * <pre>
 *   IASTTranslationUnit tu = AstParser.parse(source);
 *   FindingReporter reporter = new FindingReporter();
 *   new StyleCheckRunner()
 *       .withDefaultCheckers()
 *       .run(tu, reporter);
 * </pre>
 *
 * <p>The runner is stateless after construction; it is safe to share a
 * single instance across threads.</p>
 */
public final class StyleCheckRunner {

    private final List<AstChecker> checkers;

    public StyleCheckRunner() {
        this.checkers = new ArrayList<>();
    }

    public StyleCheckRunner(List<? extends AstChecker> checkers) {
        this.checkers = new ArrayList<>(checkers);
    }

    /** Append a single rule. Returns {@code this} for fluent chaining. */
    public StyleCheckRunner with(AstChecker checker) {
        this.checkers.add(checker);
        return this;
    }

    /**
     * Register the full default set: every rule implementation on the
     * classpath. Returns {@code this}.
     */
    public StyleCheckRunner withDefaultCheckers() {
        for (AstChecker c : new AstCheckerRegistry().builtins().enabledList()) {
            this.checkers.add(c);
        }
        return this;
    }

    /** Number of registered rules. */
    public int size() { return checkers.size(); }

    /** The registered rules, in registration order. */
    public List<AstChecker> checkers() {
        return List.copyOf(checkers);
    }

    /**
     * Run every registered rule against {@code tu} and collect the findings
     * through {@code reporter}.
     *
     * <p>One AST walk feeds every rule; the findings of each rule keep the
     * rule's own id, so the reporter can attribute each one to the rule that
     * produced it.</p>
     */
    public void run(IASTTranslationUnit tu, FindingReporter reporter) {
        if (tu == null) {
            throw new IllegalArgumentException("tu is null");
        }
        if (reporter == null) {
            throw new IllegalArgumentException("reporter is null");
        }
        if (checkers.isEmpty()) return;
        AstDispatcher dispatcher = new AstDispatcher();
        for (AstChecker c : checkers) {
            dispatcher.register(c);
        }
        io.github.maijunsec.fathom.style.ast.StyleContext ctx =
                new io.github.maijunsec.fathom.style.ast.StyleContext(tu, "<inline>");
        dispatcher.run(ctx);
        for (Finding f : ctx.findings()) {
            reporter.report(f);
        }
    }
}
