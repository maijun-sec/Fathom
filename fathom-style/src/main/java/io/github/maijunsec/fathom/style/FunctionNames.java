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
package io.github.maijunsec.fathom.style;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The catalogue of function names the module's rules care about.
 *
 * <p>The lists live with the rules that own them: the
 * {@code dangerous-function} rule decides which callee names it reports and
 * the {@code obsolete-function} rule decides which withdrawn names it
 * reports. This class reads them from there instead of keeping a second
 * copy that could drift away from the rules.</p>
 *
 * <p>The data lives in code (not a properties file) so it survives even when
 * the test classpath doesn't include the resources directory.</p>
 */
public final class FunctionNames {

    private FunctionNames() {}

    /**
     * The callee names the {@code dangerous-function} rule reports.
     *
     * <p>A function is listed only when its replacement is universally
     * available and the safety win is unambiguous (buffer overrun, format
     * string, race condition, etc.). Functions that are context-dependent
     * (e.g. {@code fopen} is only safe when the result is null-checked) are
     * not listed here.</p>
     */
    public static final Set<String> DANGEROUS =
            io.github.maijunsec.fathom.style.checks.DangerousFunctionChecker.DANGEROUS;

    /**
     * The names the {@code obsolete-function} rule reports.
     *
     * <p>These have been deprecated or removed from modern C / C++; the
     * replacement is universally available.</p>
     */
    public static final Set<String> OBSOLETE =
            io.github.maijunsec.fathom.style.checks.ObsoleteFunctionChecker.OBSOLETE_CALLS;

    /**
     * Legacy data: identifiers that mark an intentional endless loop.
     *
     * <p>No rule reads this list: the {@code infinite-loop} rule works on
     * the shape of the loop rather than on the name of a function. The
     * constant is kept because it is part of this class's published
     * surface.</p>
     */
    public static final Set<String> LOOP_MARKERS = unmod(
            "loop_forever", "infinite_loop", "spin_loop");

    private static Set<String> unmod(String... names) {
        Set<String> s = new LinkedHashSet<>();
        for (String n : names) s.add(n);
        return java.util.Collections.unmodifiableSet(s);
    }

    /**
     * Pretty-print the entire catalogue, for diagnostics.
     */
    public static Map<String, Set<String>> catalogue() {
        Map<String, Set<String>> m = new LinkedHashMap<>();
        m.put("DANGEROUS", DANGEROUS);
        m.put("OBSOLETE",  OBSOLETE);
        m.put("LOOP_MARKERS", LOOP_MARKERS);
        return m;
    }
}
