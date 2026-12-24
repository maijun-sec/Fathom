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
 * Juliet CWE-416 (Use After Free) regression driver. Inherits the
 * full bucket/run/print pipeline from
 * {@link AbstractJulietTestRunner}.
 */
public class JulietTestRunnerCwe416 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE416_Use_After_Free"; }

    @Override
    protected Pattern funcNameRegex() {
        // Match `CWE416_..._bad(` and `CWE416_..._good(`. The
        // second capture group is `bad` or `good...`.
        return Pattern.compile(
                "(CWE416_Use_After_Free__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        // R1: only the use-after-free checker is wired in. Other
        // memory-safety checkers would over-report on a CWE
        // focused on UAF only.
        return DefaultCheckerRegistry.useAfterFreeOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
