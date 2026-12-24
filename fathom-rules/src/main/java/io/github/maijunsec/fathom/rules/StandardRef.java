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
package io.github.maijunsec.fathom.rules;

import java.util.Objects;

/**
 * Reference to a coding standard / taxonomy a rule belongs to. Two
 * forms are supported:
 *
 * <ul>
 *   <li>{@code cwe-N} - a CWE identifier. {@link #section()} returns
 *       the numeric part ("N").</li>
 *   <li>{@code standard-id:section} - anything else, e.g.
 *       {@code misra-cpp-2023:5.13.3},
 *       {@code autosar-cpp14:M6-5-4},
 *       {@code jsf:78}. {@link #section()} returns the part after
 *       the colon (or the entire id when no colon is present).</li>
 * </ul>
 *
 * <p>Standard references are the building blocks of the
 * rule-to-standard mapping loaded by {@link RuleStandardsRegistry}.
 * A single rule can carry multiple {@code StandardRef}s - for
 * example, MISRA C++:2023 Rule 5.13.3 (octal constants) is both
 * {@code misra-cpp-2023:5.13.3} and {@code cwe-758}.</p>
 */
public final class StandardRef {

    private final String id;
    private final String section;

    public StandardRef(String id, String section) {
        this.id = Objects.requireNonNull(id, "id");
        this.section = section == null ? "" : section;
    }

    /** Parses a textual reference like {@code cwe-78} or
     *  {@code misra-cpp-2023:5.13.3}. The {@code cwe-N} form is
     *  case-insensitive; everything else is handled as the generic
     *  {@code <standard>:<section>} pair. */
    public static StandardRef parse(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty()) return null;
        String lower = s.toLowerCase();
        if (lower.startsWith("cwe-")) {
            return new StandardRef("cwe", s.substring(4).trim());
        }
        if (lower.startsWith("cwe:")) {
            return new StandardRef("cwe", s.substring(4).trim());
        }
        int colon = s.indexOf(':');
        if (colon < 0) {
            return new StandardRef(s, "");
        }
        return new StandardRef(s.substring(0, colon).trim(),
                s.substring(colon + 1).trim());
    }

    /** Standard id (e.g. {@code cwe}, {@code misra-cpp-2023},
     *  {@code autosar-cpp14}). Never null; lowercase for the
     *  built-in {@code cwe-*} form; case preserved for
     *  user-defined standards. */
    public String id() { return id; }

    /** Section / sub-id, e.g. {@code 78} for {@code cwe-78} or
     *  {@code 5.13.3} for {@code misra-cpp-2023:5.13.3}. Empty
     *  for standards without a section. */
    public String section() { return section; }

    /** Canonical textual form. The CWE family uses the
     *  dash separator (the original convention):
     *  {@code cwe-78}. Other standards use the colon:
     *  {@code misra-cpp-2023:5.13.3}. Standards with no section
     *  are just their id. */
    public String canonical() {
        if (section.isEmpty()) return id;
        if ("cwe".equals(id)) return id + "-" + section;
        return id + ":" + section;
    }

    @Override public boolean equals(Object o) {
        if (!(o instanceof StandardRef other)) return false;
        return id.equals(other.id) && section.equals(other.section);
    }

    @Override public int hashCode() {
        return Objects.hash(id, section);
    }

    @Override public String toString() {
        return canonical();
    }
}
