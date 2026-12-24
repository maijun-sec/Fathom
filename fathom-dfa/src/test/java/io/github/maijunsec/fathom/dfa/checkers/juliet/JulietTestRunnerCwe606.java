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
 * Juliet CWE-606 (Unchecked Loop Condition) regression driver.
 *
 * <p>CWE-606: a for-loop whose bound is read from an untrusted
 * source (socket, file, env) without validation. The BAD case
 * uses the untrusted value directly as the loop bound; the GOOD
 * case has a guarding check (e.g. {@code if (data < MAX_LOOP)})
 * before the loop. Detection requires a taint flow checker that
 * tracks tainted data from socket/file/env sources to for-loop
 * bounds.</p>
 *
 * <p>Cycle 18 status: CWE-606 is currently undetected (0 TP) on
 * the corpus. The expected +200 TP would require a new
 * {@code UncheckedLoopChecker} that integrates with the existing
 * taint framework (TaintedChecker) and the for-loop IR walker.
 * Multi-day work — deferred to a future round.</p>
 */
public class JulietTestRunnerCwe606 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE606_Unchecked_Loop_Condition"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE606_Unchecked_Loop_Condition__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.all();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
