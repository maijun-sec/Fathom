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
package org.fathom.dfa.misra;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.fathom.dfa.analyze.Checker;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.checkers.DefaultCheckerRegistry;
import org.fathom.dfa.rule.TaintRuleChecker;
import org.fathom.rules.MisraCpp2023Standards;
import org.fathom.rules.RuleType;
import org.fathom.rules.StandardRef;

/**
 * The MISRA C++:2023 data-flow rules.
 *
 * <p>Only the rules that need the data-flow / taint engine live here.
 * The rest of the MISRA C++:2023 rules are pure AST checks, and they
 * live in {@code MisraCpp2023StyleRuleSet} in the {@code fathom-style}
 * module.</p>
 *
 * <h2>What the configuration decides</h2>
 *
 * <p>The rules are built from {@link MisraFlowRuleConfig}: which
 * detector backs a rule, which function-name families it uses, how
 * severe its findings are, what they say - and, through
 * {@link org.fathom.rules.RuleIdMapper}, which MISRA section the rule
 * covers. A rule's source code names none of that.</p>
 *
 * <h2>How the rules relate to the built-in rules</h2>
 *
 * <p>Three of the four rules are a built-in rule seen through a
 * standard: the lifetime rule is the use-after-free rule, the
 * read-before-write rule is the uninitialised-read rule, and the
 * undefined-behaviour rule is the taint rule. Running both would
 * report every defect twice under two names, so {@link #profile} puts
 * the built-in rule <em>in place of</em> its MISRA counterpart rather
 * than next to it. The precondition rule has no built-in counterpart
 * and is added.</p>
 *
 * <pre>
 * CheckerRegistry misra = new MisraCpp2023FlowRules()
 *         .profile(DefaultCheckerRegistry.all());
 * </pre>
 */
public final class MisraCpp2023FlowRules {

    /** The standard the sections belong to. */
    public static final String STANDARD_ID = "misra-cpp-2023";

    private final MisraFlowRuleConfig config;
    private final List<Checker> checkers;

    /** Build the rules from the bundled configuration. */
    public MisraCpp2023FlowRules() {
        this(MisraFlowRuleConfig.load());
    }

    /** Build the rules from an explicit configuration. */
    public MisraCpp2023FlowRules(MisraFlowRuleConfig config) {
        if (config == null) {
            throw new IllegalArgumentException("config is null");
        }
        this.config = config;
        List<Checker> built = new ArrayList<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            built.add(build(d));
        }
        this.checkers = List.copyOf(built);
    }

    /** The configuration the rules were built from. */
    public MisraFlowRuleConfig config() { return config; }

    /** The number of rules in the set. */
    public int size() { return checkers.size(); }

    /** The rule ids, in registration order. Each is the MISRA section
     *  the rule covers. */
    public List<String> ruleIds() {
        List<String> out = new ArrayList<>(checkers.size());
        for (Checker c : checkers) out.add(c.id());
        return out;
    }

    /** The rules, in registration order. */
    public List<Checker> checkers() { return checkers; }

    /** The rules as a registry, ready for the analysis engine. */
    public CheckerRegistry registry() {
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (Checker c : checkers) b.addInstance(c);
        return b.build();
    }

    /**
     * The MISRA profile of a registry: the given rules, with every
     * built-in rule that has a MISRA counterpart <em>replaced</em> by
     * its MISRA version.
     *
     * <p>A defect is therefore reported once, under the MISRA section,
     * rather than twice - once under the CWE rule and once under the
     * MISRA rule. The rules that have no built-in counterpart (the
     * precondition rule) are added.</p>
     *
     * @param base the rules to start from
     * @return the profile
     */
    public CheckerRegistry profile(CheckerRegistry base) {
        if (base == null) {
            throw new IllegalArgumentException("base registry is null");
        }
        Set<String> replaced = new LinkedHashSet<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            if (base.byId(d.key) != null) replaced.add(d.key);
        }
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (Checker c : base.checkers()) {
            if (!replaced.contains(c.id())) b.addInstance(c);
        }
        for (Checker c : checkers) b.addInstance(c);
        return b.build();
    }

    /**
     * The MISRA section a rule covers, e.g. {@code "11.6.2"}, or
     * {@code ""} when the rule covers none.
     */
    public String misraSectionFor(String ruleId) {
        for (StandardRef ref : standardsOf(ruleId)) {
            if (STANDARD_ID.equals(ref.id())) return ref.section();
        }
        return "";
    }

    /**
     * The standards a rule belongs to, in the canonical form the
     * findings carry (e.g. {@code "misra-cpp-2023:11.6.2"},
     * {@code "cwe-457"}).
     */
    public List<String> standardsFor(String ruleId) {
        List<String> out = new ArrayList<>();
        for (StandardRef ref : standardsOf(ruleId)) {
            out.add(ref.canonical());
        }
        return out;
    }

    private List<StandardRef> standardsOf(String ruleId) {
        if (ruleId == null) return List.of();
        return MisraCpp2023Standards.standardsFor(ruleId);
    }

    /** For tests: the same default registry as the rest of the engine. */
    public static CheckerRegistry defaultRegistry() {
        return DefaultCheckerRegistry.all();
    }

    // ─────────────────── rule construction ───────────────────

    private Checker build(MisraFlowRuleConfig.Definition d) {
        String misraId = config.misraIdFor(d.key);
        if (misraId == null) {
            throw new IllegalStateException(
                    "no MISRA section is mapped to the flow rule " + d.key);
        }
        switch (d.detector) {
            case MisraFlowRuleConfig.DETECTOR_TAINT:
                return new TaintRuleChecker(
                        misraId,
                        d.description,
                        RuleType.GENERIC_TAINT,
                        d.severity,
                        cweFor(misraId),
                        names(MisraFlowRuleConfig.sourcesOf(d)),
                        names(MisraFlowRuleConfig.sinksOf(d)),
                        names(MisraFlowRuleConfig.sanitizersOf(d)));
            case MisraFlowRuleConfig.DETECTOR_LIFETIME:
                return new MisraObjectLifetimeChecker(
                        misraId, d.description, d.severity);
            case MisraFlowRuleConfig.DETECTOR_READ_BEFORE_WRITE:
                return new MisraObjectValueReadChecker(
                        misraId, d.description, d.severity);
            default:
                throw new IllegalStateException(
                        "unknown detector for the flow rule " + d.key
                                + ": " + d.detector);
        }
    }

    /**
     * The CWE a section belongs to, in the form the rule definitions
     * use ({@code "CWE-457"}), or {@code null} when the standard does
     * not name one.
     */
    private static String cweFor(String misraId) {
        for (StandardRef ref : MisraCpp2023Standards.standardsFor(misraId)) {
            if ("cwe".equals(ref.id())) return "CWE-" + ref.section();
        }
        return null;
    }

    /**
     * A configured family, or an empty set when the rule asked for the
     * detector's default - which is how a rule definition says "use
     * the default family".
     */
    private static Set<String> names(Set<String> family) {
        return family == null ? Set.of() : family;
    }
}
