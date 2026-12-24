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
package io.github.maijunsec.fathom.dfa.misra;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.rules.RuleIdMapper;
import io.github.maijunsec.fathom.rules.misra.MisraCpp2023Families;

/**
 * The configuration of the MISRA C++:2023 data-flow rules.
 *
 * <p>Two files are read, and they answer two different questions.</p>
 *
 * <ul>
 *   <li>the <b>mapping</b> ({@code misra-cpp-2023-flow-rule-mapping.properties})
 *       says which MISRA section a rule covers. It is read by
 *       {@link RuleIdMapper}, so the association between a rule and a
 *       standard is stated in exactly one place, and the same reader
 *       serves the AST side and the data-flow side;</li>
 *   <li>the <b>definitions</b> ({@code misra-cpp-2023-flow-rules.properties})
 *       say how a rule is implemented: which detector backs it, which
 *       function-name families it uses, how severe its findings are and
 *       what it says.</li>
 * </ul>
 *
 * <p>Neither file is a rule's source code, and neither the detector
 * classes nor the rule set name a MISRA section: the detector knows
 * its own content-derived key, and the key's section is looked up in
 * the mapping.</p>
 *
 * <h2>Families</h2>
 *
 * <p>A family name is resolved against the engine's own sink families
 * first ({@code taint.sources}, {@code taint.sinks},
 * {@code path-sanitizers}, ...) and against the MISRA family file
 * second ({@code misra.precondition.sources}, ...). The engine's
 * families come first because the built-in rules use them, and a MISRA
 * rule that stands for a built-in rule must use the same
 * families.</p>
 *
 * <h2>Why a loader and not a set of constants</h2>
 *
 * <p>The rule set used to carry the section, the description, the
 * severity, the CWE and the function-name lists as Java constants, in
 * four classes that no scan path reached. Everything except the
 * detector itself now lives in a file that can be read without
 * recompiling the engine.</p>
 */
public final class MisraFlowRuleConfig {

    /** The classpath resource holding the rule-to-section mapping. */
    public static final String MAPPING_RESOURCE =
            "/misra-cpp-2023/misra-cpp-2023-flow-rule-mapping.properties";

    /** The classpath resource holding the rule definitions. */
    public static final String RULES_RESOURCE =
            "/misra-cpp-2023/misra-cpp-2023-flow-rules.properties";

    /** The detector is a taint rule: sources reach sinks. */
    public static final String DETECTOR_TAINT = "taint";

    /** The detector is the use-after-free rule: an object outlives its
     *  storage. */
    public static final String DETECTOR_LIFETIME = "lifetime";

    /** The detector is the uninitialised-read rule: a value is read
     *  before it is written. */
    public static final String DETECTOR_READ_BEFORE_WRITE = "read-before-write";

    // ─────────────────── the rules' keys ───────────────────
    //
    // A rule's key is the content-derived name of the detector that
    // backs it. It is what the rule definition file uses, what the
    // section mapping file uses, and what the Java class that
    // implements the rule names - so the key, not the section, is the
    // contract between the configuration and the code.
    //
    // A key that also names a built-in rule (Taint, UseAfterFree,
    // UninitRead) means: this MISRA rule is that rule, reported under
    // the MISRA section.

    /** The precondition rule - the one rule with no built-in
     *  counterpart. */
    public static final String KEY_PRECONDITION = "TaintPrecondition";

    /** The undefined-behaviour rule - the built-in taint rule. */
    public static final String KEY_TAINT = "Taint";

    /** The object-lifetime rule - the built-in use-after-free rule. */
    public static final String KEY_LIFETIME = "UseAfterFree";

    /** The read-before-write rule - the built-in uninitialised-read
     *  rule. */
    public static final String KEY_READ_BEFORE_WRITE = "UninitRead";

    /** One rule's implementation. */
    public static final class Definition {

        /** The content-derived key of the rule. */
        public final String key;

        /** Which detector backs the rule. */
        public final String detector;

        /** The source family, or {@code null} for the detector's
         *  default. */
        public final String sourcesFamily;

        /** The sink family, or {@code null} for the detector's
         *  default. */
        public final String sinksFamily;

        /** The sanitizer family, or {@code null} for the detector's
         *  default. */
        public final String sanitizersFamily;

        /** The severity of the findings the rule produces. */
        public final Finding.Severity severity;

        /** The text the findings carry. */
        public final String description;

        Definition(String key, String detector, String sourcesFamily,
                   String sinksFamily, String sanitizersFamily,
                   Finding.Severity severity, String description) {
            this.key = key;
            this.detector = detector;
            this.sourcesFamily = sourcesFamily;
            this.sinksFamily = sinksFamily;
            this.sanitizersFamily = sanitizersFamily;
            this.severity = severity;
            this.description = description;
        }

        @Override
        public String toString() {
            return "Definition{" + key + " -> " + detector + "}";
        }
    }

    private final List<Definition> definitions;
    private final Map<String, Definition> byKey;
    private final RuleIdMapper mapper;

    private MisraFlowRuleConfig(List<Definition> definitions,
                                 RuleIdMapper mapper) {
        this.definitions = List.copyOf(definitions);
        Map<String, Definition> index = new LinkedHashMap<>();
        for (Definition d : this.definitions) {
            if (index.put(d.key, d) != null) {
                throw new IllegalStateException(
                        "duplicate MISRA flow rule key: " + d.key);
            }
        }
        this.byKey = Collections.unmodifiableMap(index);
        this.mapper = mapper == null ? RuleIdMapper.empty() : mapper;
    }

    /** Load the bundled configuration. */
    public static MisraFlowRuleConfig load() {
        return new MisraFlowRuleConfig(loadDefinitions(RULES_RESOURCE),
                RuleIdMapper.loadFromResource(MAPPING_RESOURCE));
    }

    /** The rule definitions, in file order. */
    public List<Definition> definitions() { return definitions; }

    /** The definition of one rule, or {@code null} when the
     *  configuration does not carry it. */
    public Definition definition(String key) {
        return key == null ? null : byKey.get(key);
    }

    /** The rule-to-section mapping. */
    public RuleIdMapper mapper() { return mapper; }

    /**
     * The MISRA section id of a rule, or {@code null} when the
     * configuration does not map it.
     */
    public String misraIdFor(String key) {
        return mapper.firstStandardFor(key);
    }

    /** The MISRA section id of every rule, keyed by the rule's key. */
    public Map<String, String> misraIds() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Definition d : definitions) {
            String id = misraIdFor(d.key);
            if (id != null) out.put(d.key, id);
        }
        return out;
    }

    /**
     * The members of a family, resolved against the engine's sink
     * families first and the MISRA family file second.
     *
     * @return the members, or an empty set when the family is unknown
     */
    public static Set<String> familyMembers(String family) {
        if (family == null || family.isBlank()) return Set.of();
        Set<String> engine = SinkFamilyRegistry.defaults().family(family);
        if (!engine.isEmpty()) return engine;
        if (MisraCpp2023Families.isKnown(family)) {
            return new LinkedHashSet<>(MisraCpp2023Families.members(family));
        }
        return Set.of();
    }

    /** The members of a family's definition, or {@code null} when the
     *  definition asked for the detector's default. */
    public static Set<String> sourcesOf(Definition d) {
        return d.sourcesFamily == null ? null : familyMembers(d.sourcesFamily);
    }

    /** The members of the sink family, or {@code null} for the
     *  detector's default. */
    public static Set<String> sinksOf(Definition d) {
        return d.sinksFamily == null ? null : familyMembers(d.sinksFamily);
    }

    /** The members of the sanitizer family, or {@code null} for the
     *  detector's default. */
    public static Set<String> sanitizersOf(Definition d) {
        return d.sanitizersFamily == null ? null
                : familyMembers(d.sanitizersFamily);
    }

    private static List<Definition> loadDefinitions(String resource) {
        List<String> lines = readLines(resource);
        List<Definition> out = new ArrayList<>();
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            int eq = trimmed.indexOf('=');
            if (eq < 0) {
                throw new IllegalStateException(
                        "MISRA flow rule definition without '=': " + line);
            }
            String key = trimmed.substring(0, eq).trim();
            String value = trimmed.substring(eq + 1).trim();
            if (key.isEmpty() || value.isEmpty()) continue;
            // The description is last and may itself contain commas,
            // so the split is bounded.
            String[] parts = value.split(",", 6);
            if (parts.length < 5) {
                throw new IllegalStateException(
                        "MISRA flow rule " + key + " needs at least "
                                + "detector, sources, sinks, sanitizers "
                                + "and severity, got: " + value);
            }
            String detector = parts[0].trim();
            String sources = family(parts[1]);
            String sinks = family(parts[2]);
            String sanitizers = family(parts[3]);
            Finding.Severity severity = severity(parts[4]);
            String description = parts.length > 5 ? parts[5].trim() : "";
            out.add(new Definition(key, detector, sources, sinks,
                    sanitizers, severity, description));
        }
        if (out.isEmpty()) {
            throw new IllegalStateException(
                    "no MISRA flow rule definitions in " + resource);
        }
        return out;
    }

    /** The lines of a classpath resource, in file order. */
    private static List<String> readLines(String resource) {
        try (InputStream in = MisraFlowRuleConfig.class
                .getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException(
                        "missing MISRA flow rule definitions: " + resource);
            }
            java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(in,
                            java.nio.charset.StandardCharsets.UTF_8));
            List<String> out = new ArrayList<>();
            String line;
            while ((line = reader.readLine()) != null) out.add(line);
            return out;
        } catch (IOException e) {
            throw new IllegalStateException(
                    "failed to load MISRA flow rule definitions from "
                            + resource + ": " + e.getMessage(), e);
        }
    }

    /** A family name, or {@code null} for the detector's default. */
    private static String family(String raw) {
        String v = raw.trim();
        return v.isEmpty() || "-".equals(v) ? null : v;
    }

    private static Finding.Severity severity(String raw) {
        String v = raw.trim().toUpperCase(java.util.Locale.ROOT);
        try {
            return Finding.Severity.valueOf(v);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    "unknown severity in a MISRA flow rule: " + raw, e);
        }
    }
}
