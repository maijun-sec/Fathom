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
 * Juliet CWE-134 (Format String) regression driver.
 */
public class JulietTestRunnerCwe134 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE134_Uncontrolled_Format_String"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE134_Uncontrolled_Format_String__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        // R146-ROLLED-BACK: tried TaintRuleChecker with
        // FORMAT_STRING rule type (DefaultCheckerRegistry
        // .formatStringOnly()) to restrict the sink family to
        // format-string.sinks. Result: CWE-134 1260 TP / 420 FP
        // (R145 baseline 2244 TP / 996 FP). Net -984 TP / -576
        // FP. TaintRuleChecker's per-rule family override
        // interacts with the R5 cross-function exposure summary
        // in subtle ways (selfExposures keyed by sink family);
        // the FORMAT_STRING selfExposures miss the format-string
        // sub-family that the monolithic TaintChecker's
        // taint.sinks selfExposures already cover. Reverted to
        // the monolithic driver. R145's pointer-arith side-table
        // remains in effect. See
        // fathom-dfa/docs/R146-ROLLED-BACK-2026-07-30.md.
        return DefaultCheckerRegistry.taintOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
