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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Named, reusable collection of function-name patterns.
 * {@code RuleFamily} exists so that two {@link TaintRule}s (for
 * example {@code SqlInjection} and {@code FormatString}) can share
 * a common "untrusted input" set (the {@code taint.sources} family)
 * without redeclaring the same function-name list.
 *
 * <h2>Declaration syntax</h2>
 *
 * <p>Families live in the same {@code default-rules.properties}
 * style file as rules. A family can be declared in flat form:</p>
 * <pre>
 *   family.taint.sources = read, recv, recvfrom, fread, fgets
 * </pre>
 * <p>or in block form (recommended for long lists):</p>
 * <pre>
 *   family command.sinks {
 *       system, execve, execvp, execl, execlp, popen
 *   }
 * </pre>
 * <p>Once declared, a family is referenced inside taint rules by
 * prefixing its name with {@code @}:</p>
 * <pre>
 *   taint SqlInjection {
 *       sources = [@taint.sources]
 *       sinks   = [@sql.sinks]
 *   }
 * </pre>
 *
 * <h2>Resolution</h2>
 *
 * <p>{@link RuleSetLoader} expands every {@code @name} reference
 * before building {@link TaintRule}, so
 * {@link TaintRule#sources()} always contains concrete function
 * names - never the literal string {@code "taint.sources"}. This
 * keeps the data-flow engine oblivious to how the rule set is
 * authored.
 *
 * <p>Forward references (a rule points at a family declared later
 * in the file) are resolved by the two-pass loader. References to
 * unknown family names are preserved as comment-style literals, so
 * the engine can still classify the rule type - but a warning is
 * surfaced to the loader caller via the
 * {@link RuleSetLoader#loadFromText} diagnostics.</p>
 */
public final class RuleFamily {

    private final String name;
    private final Set<String> members;

    public RuleFamily(String name, Set<String> members) {
        this.name = Objects.requireNonNull(name, "name");
        this.members = members == null
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(members));
    }

    /** Family name, e.g. {@code "taint.sources"} or
     *  {@code "command.sinks"}. Dot-separated; lowercase by
     *  convention but not enforced. */
    public String name() { return name; }

    /** Unmodifiable set of function-name patterns. Insertion order
     *  is preserved, for report determinism. */
    public Set<String> members() { return members; }

    /** True if this family has the given name (case-sensitive on
     *  purpose - the engine relies on stable name matching). */
    public boolean isNamed(String n) {
        return n != null && n.equals(name);
    }

    @Override public String toString() {
        return "RuleFamily{" + name + " size=" + members.size() + "}";
    }
}
