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
package io.github.maijunsec.fathom.dfa.analyze;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

/**
 * Shared, rule-independent "function name" allow/block registry used by
 * taint-style and pattern-style checkers (allocation entry points, dangerous
 * functions, format-string sinks, command sinks, file-I/O sinks, ...).
 *
 * <p>This consolidates constants that were previously scattered across
 * helpers like {@code verify.TaintAnalysis} and
 * {@code NullPtrDereferenceChecker.isAllocationEntryPoint}, so new checkers
 * can declare what they need by name instead of hard-coding literal sets.
 * The lookup contract is intentionally simple:</p>
 *
 * <ul>
 *   <li>{@link #family(String)} returns the set of all function names
 *       belonging to a given family. The set is unmodifiable and a copy,
 *       so callers can iterate it without holding a lock.</li>
 *   <li>Family names are lowercase, dot-separated, and may be predefined
 *       (e.g. {@code "alloc"}, {@code "taint.sources"},
 *       {@code "taint.sinks"}) or user-defined. This class does not
 *       enforce any taxonomy; it merely acts as a thread-safe cache.</li>
 *   <li>The default table is loaded from the classpath resource
 *       {@code /sink-families.properties}. If that file is missing or
 *       unreadable, the registry is empty -- every {@code family()}
 *       lookup returns an empty set, i.e. the "no match" safe behavior.</li>
 * </ul>
 *
 * <h2>Built-in families</h2>
 *
 * <p>The {@code sink-families.properties} shipped with the package populates
 * the following families, which are used by multiple checkers in the
 * module:</p>
 *
 * <ul>
 *   <li><b>alloc</b> -- the glibc allocator family and C++
 *       {@code operator new} variants. Any C/C++ source/sink checker that
 *       needs to know "the call may return a NULL pointer" should query
 *       this family.</li>
 *   <li><b>taint.sources</b> -- the default "untrusted input" sources for
 *       the taint family. Same provenance as
 *       {@code TaintAnalysis.DEFAULT_SOURCES}.</li>
 *   <li><b>taint.sinks</b> -- the default "sensitive output" sinks for
 *       the taint family. Same provenance as
 *       {@code TaintAnalysis.DEFAULT_SINKS}.</li>
 *   <li><b>format-string.sinks</b> -- CWE-134 sinks (printf family where
 *       the format string is user-controlled).</li>
 *   <li><b>command.sinks</b> -- CWE-78 sinks (system, execve, popen, ...).</li>
 *   <li><b>file-path.sinks</b> -- CWE-22/23/36 sinks (open, fopen,
 *       CreateFile, ...).</li>
 *   <li><b>dangerous.functions</b> -- CWE-242/676 sinks (gets, strcpy,
 *       strcat, sprintf, strlen, ...).</li>
 *   <li><b>error-return.functions</b> -- functions whose return value must
 *       be checked (CWE-252).</li>
 *   <li><b>weak-crypto.functions</b> -- the CWE-327/328 weak-crypto family.</li>
 *   <li><b>weak-prng.functions</b> -- the CWE-338 weak-PRNG family.</li>
 *   <li><b>path-sanitizers</b> -- functions that produce a sanitized path,
 *       for use by CWE-22.</li>
 * </ul>
 *
 * <h2>Extension</h2>
 *
 * <p>Callers may add families at runtime via {@link #register(String, Set)},
 * or add entries to the {@code sink-families.properties} resource on the
 * parent class loader's classpath. Tests are encouraged to use the
 * programmatic registration path.</p>
 */
public final class SinkFamilyRegistry {

    private static final String RESOURCE = "/sink-families.properties";
    private static final SinkFamilyRegistry DEFAULT = loadDefault();

    private final Map<String, Set<String>> families;

    private SinkFamilyRegistry(Map<String, Set<String>> families) {
        this.families = families;
    }

    /** Process-wide default registry loaded from the classpath resource.
     *  Never null; entries are never null. */
    public static SinkFamilyRegistry defaults() {
        return DEFAULT;
    }

    /** Create a new empty registry (does not consult the classpath). For
     *  tests that need to control every entry. */
    public static SinkFamilyRegistry empty() {
        return new SinkFamilyRegistry(new LinkedHashMap<>());
    }

    /** Create a registry pre-populated with the given families. The
     *  supplied sets are copied. */
    public static SinkFamilyRegistry of(Map<String, ? extends Set<String>> families) {
        Map<String, Set<String>> copy = new LinkedHashMap<>();
        for (Map.Entry<String, ? extends Set<String>> e : families.entrySet()) {
            copy.put(e.getKey(), Collections.unmodifiableSet(new HashSet<>(e.getValue())));
        }
        return new SinkFamilyRegistry(copy);
    }

    /** Look up the set of function names registered under {@code family}.
     *  Returns an empty set if the family is unknown. */
    public Set<String> family(String family) {
        Objects.requireNonNull(family, "family");
        Set<String> s = families.get(family);
        return s == null ? Set.of() : s;
    }

    /** Add (or replace) the set of function names for a family. The
     *  supplied set is copied; later mutations do not affect the
     *  registry. */
    public void register(String family, Set<String> names) {
        Objects.requireNonNull(family, "family");
        Objects.requireNonNull(names, "names");
        families.put(family, Collections.unmodifiableSet(new HashSet<>(names)));
    }

    /** Merge {@code other} into this registry. Existing families are
     *  replaced. */
    public void merge(SinkFamilyRegistry other) {
        Objects.requireNonNull(other, "other");
        for (Map.Entry<String, Set<String>> e : other.families.entrySet()) {
            register(e.getKey(), e.getValue());
        }
    }

    /** Snapshot of all registered families. Primarily for diagnostics. */
    public Map<String, Set<String>> snapshot() {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> e : families.entrySet()) {
            out.put(e.getKey(), Collections.unmodifiableSet(new HashSet<>(e.getValue())));
        }
        return Collections.unmodifiableMap(out);
    }

    private static SinkFamilyRegistry loadDefault() {
        Map<String, Set<String>> families = new LinkedHashMap<>();
        Properties props = new Properties();
        try (InputStream in = SinkFamilyRegistry.class.getResourceAsStream(RESOURCE)) {
            if (in != null) props.load(in);
        } catch (IOException e) {
            // ignore -- treat as empty registry; callers get an empty family()
        }
        for (String key : props.stringPropertyNames()) {
            String value = props.getProperty(key, "").trim();
            if (value.isEmpty()) continue;
            Set<String> set = new HashSet<>();
            for (String token : value.split(",")) {
                String t = token.trim();
                if (!t.isEmpty()) set.add(t);
            }
            if (!set.isEmpty()) families.put(key, Collections.unmodifiableSet(set));
        }
        return new SinkFamilyRegistry(families);
    }
}
