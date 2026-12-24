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
package io.github.maijunsec.fathom.dfa.context;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * R30: access path used by field-sensitive analysis.
 *
 * <p>Represents a struct/object field chain like
 * {@code base.field1.field2.field3}. It is the data-flow equivalent of an
 * LLVM {@code getelementptr} chain: each step is either a struct field
 * access ({@code .x}), a pointer deref ({@code ->x}), or an array index
 * ({@code [i]}). This class only cares about "N steps along the path",
 * not which kind.
 *
 * <p>k-limit application: when {@code depth > k}, the entire path folds
 * to {@link #TOP} (a single global over-approximation sentinel), which
 * keeps the analysis finite.
 *
 * <p>AccessPath is an immutable value. Use
 * {@link #intern(String, String...)} so the builder deduplicates and we
 * never produce multiple instances for the same path.
 */
public final class AccessPath {

    /** Empty path (the variable itself, no field accesses). */
    public static final AccessPath EMPTY = new AccessPath("", Collections.emptyList());

    /** "Over-limit" sentinel -- paths deeper than the k-limit fold here. */
    public static final AccessPath TOP = new AccessPath("<<TOP>>", Collections.emptyList());

    /** Depth upper bound. Past this, the path folds to TOP. */
    public static final int MAX_DEPTH = 32;

    /** Human-readable name (for debugging). */
    private final String name;

    /** Field names visited in order from the root. An empty list means the root itself. */
    private final List<String> fields;

    private final int hash;

    private AccessPath(String name, List<String> fields) {
        if (fields.size() > MAX_DEPTH) {
            throw new IllegalArgumentException(
                    "AccessPath too deep: " + fields.size() + " > " + MAX_DEPTH);
        }
        this.name = name;
        this.fields = List.copyOf(fields);
        this.hash = computeHash(this.name, this.fields);
    }

    public String rootName() { return name; }
    public List<String> fields() { return fields; }
    public int depth() { return fields.size(); }

    /** First field after the root (null when depth=0). */
    public String firstField() {
        return fields.isEmpty() ? null : fields.get(0);
    }

    /** Last field. */
    public String lastField() {
        return fields.isEmpty() ? null : fields.get(fields.size() - 1);
    }

    /**
     * Append a field to the end of the path. If the new depth would exceed
     * {@code kLimit}, fold to TOP.
     *
     * @param field  field name (must not contain '.' or '[')
     * @param kLimit field-sensitivity depth limit (0 = no field expansion)
     */
    public AccessPath append(String field, int kLimit) {
        if (this == TOP) return TOP;
        if (kLimit <= 0) return TOP;
        if (fields.size() >= kLimit) return TOP;
        if (field == null) return this;
        List<String> next = new ArrayList<>(fields.size() + 1);
        next.addAll(fields);
        next.add(field);
        return intern(name, next);
    }

    /** Unbounded append (used for internal analysis / diagnostics). */
    public AccessPath appendUnlimited(String field) {
        if (this == TOP) return TOP;
        if (field == null) return this;
        List<String> next = new ArrayList<>(fields.size() + 1);
        next.addAll(fields);
        next.add(field);
        return intern(name, next);
    }

    /** Drop the first field and return the rest. depth=0 returns EMPTY. */
    public AccessPath tail() {
        if (this == TOP) return TOP;
        if (fields.isEmpty()) return EMPTY;
        return intern(name, fields.subList(1, fields.size()));
    }

    /** Whether the path has been truncated to TOP. */
    public boolean isTop() {
        return this == TOP;
    }

    /**
     * Two paths are "equal" iff they share root + fields. TOP is not
     * equal to any non-TOP (conservative: TOP is its own unknown set).
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof AccessPath that)) return false;
        return name.equals(that.name) && fields.equals(that.fields);
    }

    @Override
    public int hashCode() {
        return hash;
    }

    @Override
    public String toString() {
        if (this == TOP) return "<TOP>";
        if (fields.isEmpty()) return name;
        StringBuilder sb = new StringBuilder(name);
        for (String f : fields) {
            sb.append('.').append(f);
        }
        return sb.toString();
    }

    private static int computeHash(String name, List<String> fields) {
        int h = name.hashCode();
        for (String f : fields) h = 31 * h + f.hashCode();
        return h;
    }

    // ---------- intern table ----------

    private static final java.util.concurrent.ConcurrentHashMap<String, AccessPath> INTERN =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** Build a path from a root + field list. */
    public static AccessPath of(String rootName, List<String> fields) {
        if (rootName == null || rootName.isEmpty()) return EMPTY;
        if (fields == null) return EMPTY;
        // truncate to MAX_DEPTH
        List<String> truncated = fields.size() > MAX_DEPTH
                ? fields.subList(0, MAX_DEPTH)
                : fields;
        // R260: a path with a root but no fields is a *rooted* path, not
        // the global empty path. The old code returned EMPTY whenever the
        // field list was empty, which made every root variable share one
        // key: the field-sensitive points-to table keyed by AccessPath
        // collapsed "p", "q" and everything else into a single bucket, so
        // field sensitivity could not distinguish two objects at all.
        String key = rootName + "#" + String.join(".", truncated);
        return INTERN.computeIfAbsent(key, k -> new AccessPath(rootName, truncated));
    }

    /** Convenience: a single-field path. */
    public static AccessPath of(String rootName, String field) {
        return of(rootName, List.of(field));
    }

    /** Convenience: varargs. */
    public static AccessPath of(String rootName, String... fields) {
        return of(rootName, Arrays.asList(fields));
    }

    /** Intern (for reuse during internal analysis concatenation). */
    public static AccessPath intern(String rootName, List<String> fields) {
        return of(rootName, fields);
    }

    /** Parse a human-readable string (for tests / diagnostics). */
    public static AccessPath parse(String s) {
        if (s == null || s.isEmpty()) return EMPTY;
        if (s.equals("<TOP>")) return TOP;
        int dot = s.indexOf('.');
        // R260: a root-only string ("p") is a rooted path, not EMPTY.
        if (dot < 0) return of(s, List.of());
        String root = s.substring(0, dot);
        String[] fields = s.substring(dot + 1).split("\\.");
        return of(root, Arrays.asList(fields));
    }
}
