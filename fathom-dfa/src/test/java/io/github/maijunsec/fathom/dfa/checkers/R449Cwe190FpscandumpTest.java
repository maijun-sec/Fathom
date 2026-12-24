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
package io.github.maijunsec.fathom.dfa.checkers;

import java.util.List;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.AbstractJulietTestRunner;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;

/**
 * R449 (2026-08-10): sanity-check that the R448 + R449 wins
 * are stable on a CWE-190 partial baseline. Runs the full
 * CWE-190 corpus and asserts the post-R449 metrics are
 * identical to R448. The actual FP list (used for the
 * +231 FP analysis in R449 doc) was extracted from
 * {@code JulietTestRunnerCwe190} surefire output.
 *
 * <p>This test exists as a regression guard: if R450+ changes
 * the R448 helper, this test will fail and force a re-baseline.
 */
public class R449Cwe190FpscandumpTest extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE190_Integer_Overflow"; }

    @Override
    protected java.util.regex.Pattern funcNameRegex() {
        return java.util.regex.Pattern.compile(
                "(CWE190_Integer_Overflow__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.integerOverflowOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
