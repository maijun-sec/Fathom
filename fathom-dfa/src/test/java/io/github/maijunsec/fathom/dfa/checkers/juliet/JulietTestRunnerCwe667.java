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
 * Juliet CWE-667 (Improper Locking) regression driver.
 *
 * <p>For R136 we run the {@link io.github.maijunsec.fathom.dfa.checkers.resource.LockLeakChecker}
 * alone (so the only findings are lock-leak findings). The
 * Juliet Cwe667 family is straightforward: bad() acquires a
 * lock and never releases it; good() acquires + releases.
 * The MVP heuristic (per-function Acquire / Release count
 * compare) catches the basic case cleanly. Path-sensitive
 * matching (Acquire on if-branch without matching Release on
 * else-branch) is a R136+ follow-up.</p>
 */
public class JulietTestRunnerCwe667 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE667_Improper_Locking"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE667_Improper_Locking__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.lockLeakOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
