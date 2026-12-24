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

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * Legacy entry point for the {@code dangerous-function} rule: a call to a function whose semantics cannot be made safe in portable code.
 *
 * <p>The rule itself lives in
 * {@link io.github.maijunsec.fathom.style.checks.DangerousFunctionChecker} - that is the implementation the
 * rule registry picks up, the one the rule catalogue lists and the one the
 * corpus baseline measures. This class only keeps the old call shape alive,
 * for a caller that holds a single rule and wants to run it over one
 * translation unit.</p>
 *
 * <p>It deliberately does <em>not</em> implement
 * {@link io.github.maijunsec.fathom.style.ast.AstChecker}: the registry scans the whole
 * {@code io.github.maijunsec.fathom.style} tree, and a second implementation of the same
 * rule would be registered under the same simple name and would report the
 * same findings a second time.</p>
 */
public final class DangerousFunctionChecker {

    /** The rule this facade delegates to. */
    private final io.github.maijunsec.fathom.style.checks.DangerousFunctionChecker rule =
            new io.github.maijunsec.fathom.style.checks.DangerousFunctionChecker();

    /** The rule id the delegated rule reports under. */
    public String ruleId() {
        return rule.ruleId();
    }

    /**
     * Run the rule over one translation unit.
     *
     * @param tu       the translation unit
     * @param reporter where the findings go
     * @return the number of findings produced
     */
    public int check(IASTTranslationUnit tu, FindingReporter reporter) {
        return rule.run(tu, reporter);
    }

    /**
     * Run the rule over one translation unit, with the source text.
     *
     * @param tu       the translation unit
     * @param reporter where the findings go
     * @param source   the source text, or {@code null} when it is not available
     * @return the number of findings produced
     */
    public int check(IASTTranslationUnit tu, FindingReporter reporter, String source) {
        return rule.run(tu, reporter, source);
    }
}
