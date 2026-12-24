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
 * Juliet CWE-835 (Infinite Loop) regression driver.
 *
 * <p>R117-3: INFINITE_LOOP. The Juliet corpus has 6
 * testcases covering {@code for} / {@code while} /
 * {@code do-while} / &quot;constant true&quot; / &quot;empty&quot;
 * patterns. The bad pattern is a loop whose iteration count
 * is not provably finite (e.g. {@code for (i = 0; i >= 0; i
 * = (i+1)%256)} — the bound is &gt;=0 but the induction
 * variable modulos back to 0, so the loop runs forever).</p>
 *
 * <p>The {@code InfiniteLoopChecker} already handles the
 * simple constant-truthy form ({@code while(1)} /
 * {@code for(;;)}). The CWE-835 Juliet patterns are
 * <em>not</em> constant-truthy (the bound is a real
 * expression, not a literal {@code 1}), so the existing
 * pattern check is the wrong tool for them. The test
 * runner still reports the cross-product attribution; the
 * expected behaviour is &quot;low TP, high FN&quot; until
 * the R117-3b Z3 bounded-loop proof lands.</p>
 */
public class JulietTestRunnerCwe835 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE835_Infinite_Loop"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE835_Infinite_Loop__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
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
