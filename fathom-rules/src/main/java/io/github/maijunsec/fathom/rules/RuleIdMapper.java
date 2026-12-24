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
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * Maps content-derived rule ids (such as the canonical id
 * {@code "octal-constant"} for {@code OctalConstantChecker}) to one
 * or more standard-derived rule ids (such as
 * {@code "MisraCpp_5_13_3"}).
 *
 * <p>The mapping is loaded from a {@code key=value} properties
 * file. Each line has the form:</p>
 *
 * <pre>
 *   &lt;semantic-id&gt; = &lt;standards-id&gt;[, &lt;standards-id&gt;...]
 * </pre>
 *
 * <p>For example, the MISRA C++:2023 mapping file
 * {@code /misra-cpp-2023/misra-cpp-2023-rule-mapping.properties}
 * contains entries like:</p>
 *
 * <pre>
 *   octal-constant    = MisraCpp_5_13_3
 *   no-recursion      = MisraCpp_8_2_10
 *   uninitialised-read = MisraCpp_11_6_2
 * </pre>
 *
 * <p>A single semantic rule can map to multiple standards (a rule
 * can be both MISRA and AUTOSAR at once). The mapper returns the
 * full list of mapped ids in declaration order.</p>
 *
 * <h2>Why decouple?</h2>
 *
 * <p>By keeping the rule-to-standard mapping in external config,
 * rule source never hard-codes a specific standard taxonomy.
 * Renaming a rule class (say from {@code MisraCpp_5_13_3} to
 * {@code OctalConstantChecker}) doesn't require editing any rule
 * code; adding a new standard (e.g. AUTOSAR C++14) is a config-file
 * change, not a code change.</p>
 */
public final class RuleIdMapper {

    private final Map<String, List<String>> map;

    public RuleIdMapper(Map<String, List<String>> map) {
        this.map = Collections.unmodifiableMap(map);
    }

    /** Empty mapper. Every {@link #standardsFor} call returns an
     *  empty list. */
    public static RuleIdMapper empty() {
        return new RuleIdMapper(Map.of());
    }

    /** Loads a mapper from a classpath resource. Returns an empty
     *  mapper if the resource is missing. */
    public static RuleIdMapper loadFromResource(String resource) {
        if (resource == null) return empty();
        Properties p = new Properties();
        try (InputStream in = RuleIdMapper.class
                .getResourceAsStream(resource)) {
            if (in == null) return empty();
            p.load(in);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "failed to load rule id mapping from "
                            + resource + ": " + e.getMessage(), e);
        }
        return fromProperties(p);
    }

    /** Builds a mapper from a {@link Properties} object. */
    public static RuleIdMapper fromProperties(Properties p) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String name : p.stringPropertyNames()) {
            String value = p.getProperty(name, "").trim();
            if (value.isEmpty()) continue;
            String[] parts = value.split(",");
            List<String> ids = new ArrayList<>(parts.length);
            for (String p2 : parts) {
                String trimmed = p2.trim();
                if (!trimmed.isEmpty()) ids.add(trimmed);
            }
            out.put(name.trim(), Collections.unmodifiableList(ids));
        }
        return new RuleIdMapper(out);
    }

    /** All standard-derived rule ids associated with
     *  {@code semanticId}, in declaration order. Returns an empty
     *  list when the rule has no mapping. */
    public List<String> standardsFor(String semanticId) {
        if (semanticId == null) return List.of();
        List<String> v = map.get(semanticId);
        return v == null ? List.of() : v;
    }

    /** The first standard-derived rule id, or {@code null} when
     *  there is no mapping. Convenience for one-to-one mappings. */
    public String firstStandardFor(String semanticId) {
        List<String> v = standardsFor(semanticId);
        return v.isEmpty() ? null : v.get(0);
    }

    /** The first standard-derived rule id, falling back to
     *  {@code semanticId} when there is no mapping. For callers
     *  that want a non-empty fallback. */
    public String firstStandardOrSelf(String semanticId) {
        String s = firstStandardFor(semanticId);
        return s == null ? semanticId : s;
    }

    /** All semantic ids that have at least one standard mapping. */
    public Set<String> semanticIds() {
        return map.keySet();
    }

    /** Number of semantic ids that have at least one standard
     *  mapping. */
    public int size() { return map.size(); }

    /** Reverse lookup: all semantic ids mapped to
     *  {@code standardsId}. For "show all rules classified as
     *  MISRA 5.13.3". */
    public List<String> semanticIdsFor(String standardsId) {
        if (standardsId == null) return List.of();
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : map.entrySet()) {
            if (e.getValue().contains(standardsId)) {
                out.add(e.getKey());
            }
        }
        return Collections.unmodifiableList(out);
    }
}
