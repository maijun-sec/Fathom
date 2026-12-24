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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.util.List;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * Juliet CWE-561 (Dead Code) regression driver.
 *
 * <p>R117-1: DEADCODE / R117-2: UNREACHABLE. The two
 * checkers live behind the {@code codeQualityOnly} registry
 * along with INFINITE_LOOP / USELESS_CALL / NO_EFFECT /
 * UNUSED_VALUE. CWE-561's Juliet corpus only contains two
 * files ({@code return_before_code_01},
 * {@code unused_function_01}) so the absolute TP/FP count
 * is small, but the
 * bad/good attribution exercises the same code path the
 * rest of the Juliet family-split / cross-product attribution
 * uses.</p>
 *
 * <p>Note: the existing Cwe562 / Cwe416 / Cwe190 etc. runners
 * call {@link DefaultCheckerRegistry#all()} which includes
 * the 6 code-quality checkers. That means the 35/35 baseline
 * is the actual regression target for the 6 new checkers;
 * a check that fires on a non-code-quality Juliet pattern is
 * a regression even if the new Cwe561/563/835 runners are
 * green. R117 doc captures the post-R117 cross-checker
 * numbers.</p>
 */
public class JulietTestRunnerCwe561 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE561_Dead_Code"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE561_Dead_Code__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.codeQualityOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
