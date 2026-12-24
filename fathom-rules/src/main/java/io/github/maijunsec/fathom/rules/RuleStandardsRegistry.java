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

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Registry of rule-to-standard mappings. Decouples "how a rule
 * fires" (the rule definition in DSL or code) from "which standards
 * the rule is associated with" (this registry, loaded from a
 * properties-style config).
 *
 * <h2>Why decouple?</h2>
 *
 * <p>A single rule often belongs to multiple standards. MISRA
 * C++:2023 Rule 5.13.3 (no octal constants) is also CWE-758
 * (reliance on undefined behavior); CWE-1006 (bad coding practices)
 * covers a dozen MISRA rules. Hard-coding the standards in each
 * rule file forces duplication for cross-listed rules. A registry
 * lets a single rule carry N standards, and lets standards change
 * without touching rule code.</p>
 *
 * <h2>Config file format</h2>
 *
 * <pre>
 * # File: rule-standards.properties
 * # One `standard <id> { ... }` block per rule.
 * standard MisraCpp_5_13_3 {
 *     references = [cwe-758, misra-cpp-2023:5.13.3]
 *     category   = "lexical-conventions"
 *     title      = "Octal constants shall not be used"
 * }
 * </pre>
 *
 * <p>The {@code references} list contains the standards the rule is
 * associated with. Each entry is either {@code cwe-N} or
 * {@code standard:section}. Unknown forms are stored as-is and left
 * to the reporter to handle.</p>
 *
 * <p>Optional metadata fields ({@code category}, {@code title},
 * {@code url}) are exposed via {@link #metadata(String)}. The
 * engine itself does not consume them; downstream reporters
 * (SARIF, dashboards, etc.) read them to enrich the output.</p>
 */
public final class RuleStandardsRegistry {

    private final Map<String, List<StandardRef>> refs;
    private final Map<String, Map<String, String>> metadata;

    public RuleStandardsRegistry(Map<String, List<StandardRef>> refs,
                                 Map<String, Map<String, String>> metadata) {
        this.refs = Collections.unmodifiableMap(refs);
        this.metadata = metadata == null
                ? Map.of()
                : Collections.unmodifiableMap(metadata);
    }

    /** Empty registry. Useful for tests and as a default. */
    public static RuleStandardsRegistry empty() {
        return new RuleStandardsRegistry(Map.of(), Map.of());
    }

    /** Load a registry from a classpath resource. Returns
     *  an empty registry when the resource isn't on the
     *  classpath (the file is optional). */
    public static RuleStandardsRegistry loadFromResource(String resource) {
        if (resource == null) return empty();
        try (InputStream in = RuleStandardsRegistry.class
                .getResourceAsStream(resource)) {
            if (in == null) return empty();
            String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return parse(text);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "failed to load rule standards from "
                            + resource + ": " + e.getMessage(), e);
        }
    }

    /** Parse a registry from raw text. Used by tests and
     *  by the {@link #loadFromResource} helper.
     *
     * <p>Two equivalent forms are accepted and may be
     *  freely mixed in the same file:</p>
     *
     * <h3>Structured form (preferred for hand-written files)</h3>
     * <pre>
     * standard MisraCpp_5_13_3 {
     *     cwe-758
     *     misra-cpp-2023:5.13.3
     * }
     * </pre>
     *
     * <h3>Flat form (preferred for generated files)</h3>
     * <pre>
     * # &lt;rule-id&gt;.&lt;standard-id&gt; = &lt;section&gt;
     * MisraCpp_5_13_3.cwe = 758
     * MisraCpp_5_13_3.misra-cpp-2023 = 5.13.3
     * </pre>
     * The flat form is useful when one program generates
     * the mapping (e.g. extracting {@code cwe} fields from
     * the rule files); each rule gets a compact
     * {@code rule_id.standard_id = section} line per
     * standard.
     */
    public static RuleStandardsRegistry parse(String text) {
        if (text == null || text.isBlank()) return empty();
        Map<String, List<StandardRef>> refs = new LinkedHashMap<>();
        Map<String, Map<String, String>> md = new LinkedHashMap<>();
        int i = 0;
        int n = text.length();
        while (i < n) {
            // Skip whitespace and comments.
            while (i < n) {
                char c = text.charAt(i);
                if (Character.isWhitespace(c)) { i++; continue; }
                if (c == '#') {
                    while (i < n && text.charAt(i) != '\n') i++;
                    continue;
                }
                break;
            }
            if (i >= n) break;
            // Expect `standard <id> { ... }`.
            if (!consumeKeyword(text, i, "standard")) {
                // Try the flat form: `rule-id.standard = section`.
                if (tryFlatLine(text, i, refs, md)) {
                    // Skip the line.
                    while (i < n && text.charAt(i) != '\n') i++;
                    if (i < n) i++;
                    continue;
                }
                // Unknown top-level line - skip it.
                while (i < n && text.charAt(i) != '\n') i++;
                if (i < n) i++;
                continue;
            }
            i += "standard".length();
            // Skip whitespace.
            while (i < n && Character.isWhitespace(text.charAt(i))) i++;
            int idStart = i;
            while (i < n && isIdentChar(text.charAt(i))) i++;
            if (i == idStart) {
                // No id - skip the rest of the line.
                while (i < n && text.charAt(i) != '\n') i++;
                if (i < n) i++;
                continue;
            }
            String id = text.substring(idStart, i);
            // Skip whitespace and `{`.
            while (i < n && Character.isWhitespace(text.charAt(i))) i++;
            if (i >= n || text.charAt(i) != '{') {
                // Malformed - skip the rest of the line.
                while (i < n && text.charAt(i) != '\n') i++;
                if (i < n) i++;
                continue;
            }
            i++; // past '{'
            int depth = 1;
            int bodyStart = i;
            while (i < n && depth > 0) {
                char c = text.charAt(i);
                if (c == '{') depth++;
                else if (c == '}') { depth--; if (depth == 0) break; }
                else if (c == '"' || c == '\'') {
                    i = skipString(text, i);
                    continue;
                }
                i++;
            }
            String body = text.substring(bodyStart, i);
            if (i < n && text.charAt(i) == '}') i++;
            // Parse the body.
            List<StandardRef> list = new ArrayList<>();
            Map<String, String> meta = new LinkedHashMap<>();
            for (String raw : body.split("\n")) {
                String line = raw.trim();
                // Strip carriage returns and inline comments.
                if (line.contains("\r")) line = line.substring(0, line.indexOf('\r'));
                int hashAt = line.indexOf('#');
                if (hashAt >= 0) line = line.substring(0, hashAt);
                line = line.trim();
                if (line.isEmpty()) continue;
                int eq = line.indexOf('=');
                if (eq < 0) {
                    // Bare list item(s). A single line may
                    // contain multiple comma-separated refs
                    // (e.g. `cwe-78, cwe-79`) - split and
                    // parse each one.
                    for (String tok : line.split(",")) {
                        StandardRef ref = StandardRef.parse(tok);
                        if (ref != null) list.add(ref);
                    }
                    continue;
                }
                String key = line.substring(0, eq).trim();
                String value = unquote(line.substring(eq + 1).trim());
                if ("references".equals(key)) {
                    for (String tok : splitList(value)) {
                        StandardRef ref = StandardRef.parse(tok);
                        if (ref != null) list.add(ref);
                    }
                } else {
                    meta.put(key, value);
                }
            }
            refs.put(id, Collections.unmodifiableList(list));
            if (!meta.isEmpty()) md.put(id, Collections.unmodifiableMap(meta));
        }
        return new RuleStandardsRegistry(refs, md);
    }

    /** Try to interpret {@code text} starting at {@code pos}
     *  as a flat-form line: {@code <rule-id>.<standard-id>
     *  = <section>}. On success, mutates {@code refs} /
     *  {@code md} and returns true. On miss (e.g. no dot in
     *  the key, or no equals sign), leaves the maps alone
     *  and returns false. */
    private static boolean tryFlatLine(String text, int pos,
                                       Map<String, List<StandardRef>> refs,
                                       Map<String, Map<String, String>> md) {
        int n = text.length();
        int lineEnd = text.indexOf('\n', pos);
        if (lineEnd < 0) lineEnd = n;
        // Read the rest of the line; bail on any non-printable.
        int eq = -1;
        int dot = -1;
        for (int k = pos; k < lineEnd; k++) {
            char c = text.charAt(k);
            if (c == '\r') continue;
            if (c == '=' && eq < 0) eq = k;
            else if (c == '.' && dot < 0) dot = k;
        }
        if (eq < 0 || dot < 0) return false;
        if (dot >= eq) return false; // dot must be in the key
        String key = text.substring(pos, eq).trim();
        if (key.isEmpty()) return false;
        int lastDot = key.lastIndexOf('.');
        if (lastDot <= 0 || lastDot >= key.length() - 1) return false;
        String ruleId = key.substring(0, lastDot);
        String standardId = key.substring(lastDot + 1);
        if (ruleId.isEmpty() || standardId.isEmpty()) return false;
        String value = unquote(text.substring(eq + 1, lineEnd).trim());
        if (value.isEmpty()) return false;
        // Recognise `cwe` (special case) - convert to `cwe-N`.
        if ("cwe".equalsIgnoreCase(standardId)) {
            addRef(refs, ruleId, new StandardRef("cwe", value));
        } else {
            addRef(refs, ruleId, new StandardRef(standardId, value));
        }
        return true;
    }

    private static void addRef(Map<String, List<StandardRef>> refs,
                               String ruleId, StandardRef ref) {
        List<StandardRef> existing = refs.computeIfAbsent(
                ruleId, k -> new ArrayList<>());
        // Avoid duplicates that arise from hand-edited
        // files that list a ref twice.
        for (StandardRef r : existing) {
            if (r.equals(ref)) return;
        }
        existing.add(ref);
    }

    /** Standards associated with {@code ruleId}, in the
     *  order they were declared. Returns an empty list when
     *  the rule has no mapping. Never null. */
    public List<StandardRef> standardsFor(String ruleId) {
        List<StandardRef> r = refs.get(ruleId);
        return r == null ? List.of() : r;
    }

    /** Optional metadata (category / title / url) for the
     *  rule, or an empty map when none was declared. */
    public Map<String, String> metadata(String ruleId) {
        return metadata.getOrDefault(ruleId, Map.of());
    }

    /** All rule ids that have at least one standard. */
    public Set<String> ruleIds() { return refs.keySet(); }

    /** Number of rules that have at least one standard. */
    public int size() { return refs.size(); }

    /** Reverse lookup: every rule that maps to {@code ref}.
     *  Useful for "show me all CWE-78 rules" or "give me
     *  every MISRA 5.13.* rule". */
    public List<String> rulesFor(StandardRef ref) {
        if (ref == null) return List.of();
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, List<StandardRef>> e : refs.entrySet()) {
            for (StandardRef r : e.getValue()) {
                if (r.equals(ref)) { out.add(e.getKey()); break; }
            }
        }
        return Collections.unmodifiableList(out);
    }

    /** Reverse lookup by standard id (e.g. "cwe"). The
     *  returned list preserves declaration order. */
    public List<String> rulesForStandard(String standardId) {
        if (standardId == null) return List.of();
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, List<StandardRef>> e : refs.entrySet()) {
            for (StandardRef r : e.getValue()) {
                if (standardId.equals(r.id())) { out.add(e.getKey()); break; }
            }
        }
        return Collections.unmodifiableList(out);
    }

    private static boolean isIdentChar(char c) {
        return Character.isLetterOrDigit(c)
                || c == '_' || c == '.' || c == '-' || c == '/';
    }

    private static boolean consumeKeyword(String text, int pos, String kw) {
        if (pos + kw.length() > text.length()) return false;
        for (int i = 0; i < kw.length(); i++) {
            char c = text.charAt(pos + i);
            char k = kw.charAt(i);
            if (i == 0) {
                if (c != k && c != Character.toUpperCase(k)) return false;
            } else {
                if (c != k) return false;
            }
        }
        // Must be followed by whitespace or end.
        if (pos + kw.length() < text.length()) {
            char nx = text.charAt(pos + kw.length());
            if (!Character.isWhitespace(nx) && nx != '{' && nx != '(') return false;
        }
        return true;
    }

    private static int skipString(String text, int pos) {
        char q = text.charAt(pos);
        int i = pos + 1;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c == '\\' && i + 1 < text.length()) { i += 2; continue; }
            if (c == q) return i + 1;
            i++;
        }
        return i;
    }

    private static String unquote(String s) {
        s = s.trim();
        if (s.length() >= 2 && s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"') {
            return s.substring(1, s.length() - 1);
        }
        if (s.length() >= 2 && s.charAt(0) == '\'' && s.charAt(s.length() - 1) == '\'') {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static List<String> splitList(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        s = s.trim();
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1);
        int i = 0;
        int n = s.length();
        while (i < n) {
            while (i < n && (Character.isWhitespace(s.charAt(i)) || s.charAt(i) == ',')) i++;
            if (i >= n) break;
            String tok;
            if (s.charAt(i) == '"' || s.charAt(i) == '\'') {
                char q = s.charAt(i);
                int end = s.indexOf(q, i + 1);
                if (end < 0) end = n - 1;
                tok = s.substring(i + 1, end);
                i = end + 1;
            } else {
                int start = i;
                while (i < n && s.charAt(i) != ',') i++;
                tok = s.substring(start, i).trim();
            }
            if (!tok.isEmpty()) out.add(tok);
        }
        return out;
    }
}
