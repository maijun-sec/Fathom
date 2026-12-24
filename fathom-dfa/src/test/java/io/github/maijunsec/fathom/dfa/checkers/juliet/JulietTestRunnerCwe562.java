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
 * Juliet CWE-562 (Return of Stack Variable Address) regression driver.
 */
public class JulietTestRunnerCwe562 extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE562_Return_of_Stack_Variable_Address"; }

    @Override
    protected Pattern funcNameRegex() {
        return Pattern.compile(
                "(CWE562_Return_of_Stack_Variable_Address__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    /**
     * CWE562 uses helper functions {@code helperBad} and
     * {@code helperGood*} whose names do not start with
     * {@code bad} or {@code good}, so the base class's
     * built-in short-name regex misses them. Override the
     * short-name scanner to also match the helper-name
     * convention so per-file attribution can resolve a
     * finding emitted from {@code helperBad} back to the
     * bucket's canonical {@code _bad}.
     */
    @Override
    protected java.util.regex.Pattern shortNamePattern() {
        // CWE562 declares its FLAW/FIX bodies in helpers named
        // `helperBad` / `helperGood*` whose return type often
        // carries a pointer (`char *helperBad()`). The base
        // class's default regex only matches bare
        // `bad\w*|good\w*` so it would miss these.
        //
        // Use two capture groups: group(1) is the BAD-class
        // name (`bad*` or `helperBad*`); group(2) is the GOOD-
        // class name (`good*` or `helperGood*`). The base class
        // reads group(1) and routes to badNames / goodNames
        // accordingly. (This intentionally differs from the
        // default which uses a single group for the bucket-
        // ambiguous `bad\w*|good\w*`.)
        return java.util.regex.Pattern.compile(
                "(?:static\\s+)?(?:void|int|char|size_t|wchar_t|long|unsigned)"
                + "\\s*\\*?\\s*"
                + "(?:(bad\\w*|helper(Bad\\w*))|(good\\w*|helper(Good\\w*)))\\s*\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.returnStackAddrOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }
}
