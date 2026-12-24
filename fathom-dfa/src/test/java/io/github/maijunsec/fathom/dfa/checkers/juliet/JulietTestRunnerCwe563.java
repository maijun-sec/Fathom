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
 * Juliet CWE-563 (Unused Variable) regression driver.
 *
 * <p>R117-4: UNUSED_VALUE. The Juliet corpus has 366
 * testcases covering global / local / init / function-arg
 * unused-variable patterns. The bad pattern is "set a
 * variable and never read it" (write-then-discard) which
 * maps to the {@code UnusedValueChecker} — a discarded
 * {@code Assign} whose target is never read.</p>
 *
 * <p>The good pattern is "set and use" or "set without
 * overwrite" — the latter being the actual Juliet FIX
 * (don't overwrite a global before reading it).</p>
 *
 * <p>The 366 files stress both the checker's precision
 * (it must NOT fire on the &quot;set-then-use&quot; good
 * form) and its recall (it must fire on the &quot;set-then-
 * discard&quot; bad form). The base class's
 * {@code expandFamilyNames} cross-product handles the
 * 65-family a/b/c/d/e splits automatically; nothing
 * CWE-563-specific is needed here.</p>
 */
public class JulietTestRunnerCwe563 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE563_Unused_Variable"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE563_Unused_Variable__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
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
