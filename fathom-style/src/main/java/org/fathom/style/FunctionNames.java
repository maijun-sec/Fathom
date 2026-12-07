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
package org.fathom.style;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Curated lists of dangerous and obsolete C / C++ library
 * function names. The data lives in code (not a properties
 * file) so it survives even when the test classpath doesn't
 * include the resources directory.
 *
 * <p>The lists are deliberately conservative — a function is
 * listed only when its replacement is universally available
 * and the safety win is unambiguous (buffer overrun, format
 * string, race condition, etc.). Functions that are
 * context-dependent (e.g. {@code fopen} is only safe when the
 * result is null-checked) are NOT listed here; they are caught
 * by {@link UncheckedMallocChecker} (a sibling style check
 * for CWE-690).</p>
 */
public final class FunctionNames {

    private FunctionNames() {}

    /**
     * CWE-676: function names whose use is inherently
     * dangerous because they cannot be made safe in portable
     * code. Names match the {@code dangerous.functions}
     * family in {@code sink-families.properties} so the
     * existing data-flow checkers agree.
     */
    public static final Set<String> DANGEROUS = unmod(
            "gets", "strcpy", "strcat", "sprintf", "vsprintf",
            "scanf", "vscanf", "strlen", "wcscpy", "wcscat", "alloca");

    /**
     * CWE-477: function names that have been deprecated or
     * removed from modern C / POSIX. The replacement is
     * universally available and at least as fast.
     */
    public static final Set<String> OBSOLETE = unmod(
            "bcopy", "bzero");

    /**
     * CWE-835: function names whose identifier is so common
     * in an infinite-loop context that we treat them as
     * "loop-marker" names. Used by
     * {@link InfiniteLoopChecker} to detect
     * {@code for(;;)} / {@code while(1)} patterns.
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
