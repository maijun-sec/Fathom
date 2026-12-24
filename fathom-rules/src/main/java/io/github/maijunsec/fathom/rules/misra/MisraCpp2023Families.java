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
package io.github.maijunsec.fathom.rules.misra;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

import io.github.maijunsec.fathom.rules.RuleFamily;

/**
 * Public API surface for the MISRA C++:2023 family definitions
 * loaded from {@code /misra-cpp-2023/misra-cpp-2023-rules.properties}.
 *
 * <p>The file declares 16 named sets of function names; style and
 * data-flow rule implementations reference them by name (e.g.
 * {@code "misra.cstring-functions"}, {@code "taint.sources"}).
 * This class exposes the underlying {@link RuleFamily} objects to
 * other modules without forcing them to re-parse the resource.</p>
 *
 * <h2>File format</h2>
 *
 * <pre>
 * family.&lt;name&gt; = item1, item2, item3
 * </pre>
 *
 * <p>Entries are matched case-sensitively against callee names
 * (style rules) or source / sink function names (DFA rules). Lines
 * starting with {@code #} are comments; blank lines are ignored.</p>
 *
 * <h2>Usage</h2>
 *
 * <pre>
 * Set&lt;String&gt; members = MisraCpp2023Families.members("misra.cstring-functions");
 * for (String s : members) {
 *     // "strcpy", "strncpy", ...
 * }
 * </pre>
 *
 * <p>Lazy loading: families are materialised only when a method on
 * this class is first called. This class is thread-safe - the
 * underlying field is {@code volatile} and the property loader is
 * stateless.</p>
 */
public final class MisraCpp2023Families {

    /** Classpath resource holding the family definitions. */
    public static final String RESOURCE = "/misra-cpp-2023/misra-cpp-2023-rules.properties";

    private static volatile Map<String, RuleFamily> cache;

    private MisraCpp2023Families() {}

    /** All families declared in the MISRA C++:2023 properties
     *  resource, keyed by the declared name (the part after
     *  {@code family.}). Map iteration order matches the file
     *  declaration order (a {@link LinkedHashMap} is used). */
    public static Map<String, RuleFamily> all() {
        Map<String, RuleFamily> c = cache;
        if (c != null) return c;
        synchronized (MisraCpp2023Families.class) {
            if (cache == null) {
                cache = loadFamilies();
            }
            return cache;
        }
    }

    /** The set of members belonging to {@code family}. Returns an
     *  empty set when the family is not declared in the resource
     *  (e.g. {@code "unknown.foo"}). */
    public static Set<String> members(String family) {
        RuleFamily f = all().get(family);
        return f == null ? Set.of() : f.members();
    }

    /** True if {@code family} is declared in the resource. */
    public static boolean isKnown(String family) {
        return all().containsKey(family);
    }

    /** Number of distinct families declared. */
    public static int size() {
        return all().size();
    }

    private static Map<String, RuleFamily> loadFamilies() {
        Properties props = new Properties();
        try (InputStream in = MisraCpp2023Families.class
                .getResourceAsStream(RESOURCE)) {
            if (in == null) return Map.of();
            props.load(in);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "failed to load MISRA C++:2023 families from "
                            + RESOURCE + ": " + e.getMessage(), e);
        }
        Map<String, RuleFamily> out = new LinkedHashMap<>();
        // Properties enumeration preserves file order.
        for (String key : props.stringPropertyNames()) {
            if (!key.startsWith("family.")) continue;
            String name = key.substring("family.".length()).trim();
            if (name.isEmpty()) continue;
            String value = props.getProperty(key, "").trim();
            if (value.isEmpty()) {
                out.put(name, new RuleFamily(name, Set.of()));
                continue;
            }
            Set<String> members = new LinkedHashSet<>();
            for (String m : value.split(",")) {
                String trimmed = m.trim();
                if (!trimmed.isEmpty()) members.add(trimmed);
            }
            out.put(name, new RuleFamily(name,
                    Collections.unmodifiableSet(members)));
        }
        return Collections.unmodifiableMap(out);
    }
}
