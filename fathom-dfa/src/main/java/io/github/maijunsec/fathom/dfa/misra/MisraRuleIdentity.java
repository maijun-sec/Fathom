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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.rules.MisraCpp2023Standards;
import io.github.maijunsec.fathom.rules.StandardRef;

/**
 * The identity of one MISRA C++:2023 data-flow rule.
 *
 * <p>A rule's identity is everything a report needs to say about it and
 * everything a rule registry needs to record it: the id the findings
 * carry, the text they carry, how severe they are, which CWE the section
 * belongs to, and which function-name families the detector uses.</p>
 *
 * <h2>Why this is one class</h2>
 *
 * <p>Before R307 the identity was spread over three places: the rule
 * set's Java constants (the description and the severity), the section
 * mapping file (the id) and the rule definition file (the families).
 * A rule that was built from the configuration and a rule that was
 * built by the scan runner - and those are two different paths, because
 * the runner instantiates a rule by its class - could therefore end up
 * with two different identities for the same rule.</p>
 *
 * <p>This class is the one reader: every path that needs to know what
 * a rule <em>is</em> asks it, and it asks the configuration. A rule's
 * source code names its <b>key</b> - the content-derived name of the
 * detector that backs it - and never a MISRA section.</p>
 */
public final class MisraRuleIdentity {

    private final String key;
    private final String ruleId;
    private final String description;
    private final Finding.Severity severity;
    private final String cwe;
    private final Set<String> sources;
    private final Set<String> sinks;
    private final Set<String> sanitizers;
    private final String detector;

    private MisraRuleIdentity(String key,
                              String ruleId,
                              String description,
                              Finding.Severity severity,
                              String cwe,
                              Set<String> sources,
                              Set<String> sinks,
                              Set<String> sanitizers,
                              String detector) {
        this.key = key;
        this.ruleId = ruleId;
        this.description = description;
        this.severity = severity;
        this.cwe = cwe;
        this.sources = Collections.unmodifiableSet(new LinkedHashSet<>(sources));
        this.sinks = Collections.unmodifiableSet(new LinkedHashSet<>(sinks));
        this.sanitizers = Collections.unmodifiableSet(new LinkedHashSet<>(sanitizers));
        this.detector = detector;
    }

    /**
     * The identity of the rule with this key, from the bundled
     * configuration.
     *
     * @param key the content-derived key of the rule
     * @return the identity
     * @throws IllegalStateException when the configuration does not
     *         carry the rule, or carries it without a section
     */
    public static MisraRuleIdentity of(String key) {
        return of(MisraFlowRuleConfig.load(), key);
    }

    /**
     * The identity of the rule with this key, from an explicit
     * configuration.
     *
     * @param config the configuration to read
     * @param key    the content-derived key of the rule
     * @return the identity
     */
    public static MisraRuleIdentity of(MisraFlowRuleConfig config, String key) {
        if (config == null) {
            throw new IllegalArgumentException("config is null");
        }
        MisraFlowRuleConfig.Definition d = config.definition(key);
        if (d == null) {
            throw new IllegalStateException(
                    "no MISRA flow rule with the key " + key);
        }
        return of(config, d);
    }

    /**
     * The identity of one configured rule.
     *
     * @param config the configuration the rule came from
     * @param d      the rule's definition
     * @return the identity
     */
    public static MisraRuleIdentity of(MisraFlowRuleConfig config,
                                       MisraFlowRuleConfig.Definition d) {
        String ruleId = config.misraIdFor(d.key);
        if (ruleId == null) {
            throw new IllegalStateException(
                    "no MISRA section is mapped to the flow rule " + d.key);
        }
        return new MisraRuleIdentity(
                d.key,
                ruleId,
                d.description,
                d.severity == null ? Finding.Severity.MEDIUM : d.severity,
                cweFor(ruleId),
                names(MisraFlowRuleConfig.sourcesOf(d)),
                names(MisraFlowRuleConfig.sinksOf(d)),
                names(MisraFlowRuleConfig.sanitizersOf(d)),
                d.detector);
    }

    /** The content-derived key of the rule. */
    public String key() { return key; }

    /** The id the findings carry, e.g. {@code "MisraCpp_4_1_3"}. */
    public String ruleId() { return ruleId; }

    /**
     * The name a rule registry records the rule under: the rule id in
     * the upper-snake spelling the registry's ids use.
     */
    public String ruleName() {
        return ruleId.toUpperCase(Locale.ROOT);
    }

    /** The text the findings carry. */
    public String description() { return description; }

    /** The severity of the findings. */
    public Finding.Severity severity() { return severity; }

    /**
     * The CWE the section belongs to, in the form the rule definitions
     * use ({@code "CWE-457"}), or {@code null} when the section names
     * none.
     */
    public String cwe() { return cwe; }

    /** The source function names, empty when the detector's default
     *  family is meant. */
    public Set<String> sources() { return sources; }

    /** The sink function names, empty when the detector's default
     *  family is meant. */
    public Set<String> sinks() { return sinks; }

    /** The sanitizer function names, empty when the detector's default
     *  family is meant. */
    public Set<String> sanitizers() { return sanitizers; }

    /** Which detector backs the rule. */
    public String detector() { return detector; }

    /**
     * The standards the section belongs to, in the canonical form the
     * findings carry (e.g. {@code "misra-cpp-2023:4.1.3"},
     * {@code "cwe-457"}).
     */
    public java.util.List<String> standards() {
        java.util.List<String> out = new java.util.ArrayList<>();
        for (StandardRef ref : MisraCpp2023Standards.standardsFor(ruleId)) {
            out.add(ref.canonical());
        }
        return out;
    }

    @Override
    public String toString() {
        return "MisraRuleIdentity{" + key + " -> " + ruleId + "}";
    }

    /**
     * The CWE a section belongs to, in the form the rule definitions
     * use, or {@code null} when the standard does not name one.
     */
    private static String cweFor(String ruleId) {
        for (StandardRef ref : MisraCpp2023Standards.standardsFor(ruleId)) {
            if ("cwe".equals(ref.id())) return "CWE-" + ref.section();
        }
        return null;
    }

    /**
     * A configured family, or an empty set when the rule asked for the
     * detector's default - which is how a rule definition says "use the
     * default family".
     */
    private static Set<String> names(Set<String> family) {
        return family == null ? Set.of() : family;
    }
}
