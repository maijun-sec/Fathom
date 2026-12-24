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
 * R404: Juliet CWE-127 (Buffer Underread) s01-only
 * regression driver. The full CWE-127 corpus is 724 files
 * (across s01-s04). The s01 sub-corpus is the baseline
 * snapshot for the CWE-127 family.
 *
 * <p>The R362 / R398 era of the OOB checker has a long
 * history of regression issues on the s01 {@code char_alloca_*}
 * pattern (R373 / R375 / R398). This driver captures
 * the s01 baseline for the post-R402 state.
 */
public class JulietTestRunnerCwe127S01 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE127_Buffer_Underread"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE127_Buffer_Underread__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.outOfBoundsOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }

    /** R404: s01-only scope (724 files). Override the corpus path. */
    @Override
    protected java.nio.file.Path julietRoot() {
        return java.nio.file.Path.of("D:/work/tools/testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE127_Buffer_Underread", "s01");
    }
}
