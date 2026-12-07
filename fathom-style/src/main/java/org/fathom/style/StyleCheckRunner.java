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
package org.fathom.style;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

import java.util.ArrayList;
import java.util.List;

/**
 * Entry point for the fathom-style pipeline. Holds an ordered
 * list of {@link StyleChecker}s and dispatches a translation
 * unit to each of them in turn.
 *
 * <p>Usage:</p>
 * <pre>
 *   IASTTranslationUnit tu = TacDemo.parse(source);
 *   FindingReporter reporter = new FindingReporter();
 *   new StyleCheckRunner()
 *       .withDefaultCheckers()
 *       .run(tu, reporter);
 * </pre>
 *
 * <p>The runner is stateless after construction; it is safe
 * to share a single instance across threads.</p>
 *
 * <p><b>Rule id enrichment (R75):</b> style checkers that
 * pre-date the canonical ruleId convention may emit findings
 * with a {@code null} ruleId. The runner post-processes
 * every finding to copy the originating checker's ruleId
 * onto the finding (if the finding didn't already set
 * one), so the reporter can attribute the issue to a
 * rule definition regardless of which style check API
 * the implementation used.</p>
 */
public final class StyleCheckRunner {

    private final List<StyleChecker> checkers;

    public StyleCheckRunner() {
        this.checkers = new ArrayList<>();
    }

    public StyleCheckRunner(List<StyleChecker> checkers) {
        this.checkers = new ArrayList<>(checkers);
    }

    /** Append a single checker. Returns {@code this} for
     *  fluent chaining. */
    public StyleCheckRunner with(StyleChecker checker) {
        this.checkers.add(checker);
        return this;
    }

    /** Register the full default set: CWE-676, CWE-477,
     *  CWE-478, CWE-484, CWE-690, CWE-835. Returns {@code this}. */
    public StyleCheckRunner withDefaultCheckers() {
        return with(new DangerousFunctionChecker())
                .with(new ObsoleteFunctionChecker())
                .with(new MissingDefaultCaseChecker())
                .with(new OmittedBreakChecker())
                .with(new UncheckedMallocChecker())
                .with(new InfiniteLoopChecker())
                .with(new org.fathom.style.checks.CinUnboundedChecker());
    }

    /** Number of registered checkers. */
    public int size() { return checkers.size(); }

    /** The registered checkers, in registration order. */
    public List<StyleChecker> checkers() {
        return List.copyOf(checkers);
    }

    /**
     * Run every registered checker against {@code tu} and
     * collect findings through {@code reporter}.
     *
     * <p>Each checker runs in a fresh finding buffer, then
     * its findings are post-processed (ruleId enrichment)
     * and forwarded to the caller's reporter. The
     * post-processing happens in the runner so individual
     * style checkers do not have to be aware of the
     * ruleId convention.</p>
     */
    public void run(IASTTranslationUnit tu, FindingReporter reporter) {
        if (tu == null) {
            throw new IllegalArgumentException("tu is null");
        }
        if (reporter == null) {
            throw new IllegalArgumentException("reporter is null");
        }
        for (StyleChecker c : checkers) {
            FindingReporter perChecker = new FindingReporter();
            c.check(tu, perChecker);
            for (Finding f : perChecker.findings()) {
                if (f.ruleId() == null) {
                    reporter.report(new Finding(
                            f.kind(), f.severity(), f.message(),
                            f.function(), f.atInstruction(), f.location(),
                            f.counterexample(),
                            c.ruleId(),
                            f.standards()));
                } else {
                    reporter.report(f);
                }
            }
        }
    }
}
