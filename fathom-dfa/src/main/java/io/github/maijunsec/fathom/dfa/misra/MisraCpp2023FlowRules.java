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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.rules.MisraCpp2023Standards;
import io.github.maijunsec.fathom.rules.StandardRef;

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
 * {@link io.github.maijunsec.fathom.rules.RuleIdMapper}, which MISRA section the rule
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
    private final java.util.Map<String, Checker> byKey;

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
        java.util.Map<String, Checker> index = new java.util.LinkedHashMap<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            Checker c = build(d);
            built.add(c);
            index.put(d.key, c);
        }
        this.checkers = List.copyOf(built);
        this.byKey = java.util.Collections.unmodifiableMap(index);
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

    /**
     * The rules' keys, in registration order.
     *
     * <p>The key is the content-derived name of the detector that backs
     * the rule; it is what the configuration and the rule's class
     * agree on.</p>
     */
    public List<String> ruleKeys() {
        List<String> out = new ArrayList<>(config.definitions().size());
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            out.add(d.key);
        }
        return out;
    }

    /**
     * The rule with this key, or {@code null} when the configuration
     * does not carry it.
     */
    public Checker checkerFor(String key) {
        if (key == null) return null;
        return byKey.get(key);
    }

    /**
     * The ids of the checkers a profile replaces in the given base.
     *
     * <p>These are the built-in rules the MISRA rules stand for: the
     * profile puts the MISRA rule <em>in place of</em> the built-in
     * one, so the built-in one does not run.</p>
     *
     * @param base the rules the profile is applied to
     * @return the ids of the checkers that are replaced
     */
    public Set<String> replacedCheckerIds(CheckerRegistry base) {
        if (base == null) return Set.of();
        Set<String> out = new LinkedHashSet<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            if (base.byId(d.key) != null) out.add(d.key);
        }
        return out;
    }

    /** The rules as a registry, ready for the analysis engine. */
    public CheckerRegistry registry() {
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (Checker c : checkers) b.addInstance(c);
        return b.build();
    }

    /**
     * The rules as registry entries: a stable id, the class that
     * implements the rule, and the identity the rule carries.
     *
     * <p>A rule registry needs a UUID and a name for every rule, and
     * the class the runner instantiates it from. The UUID is contract
     * data and lives with the other rules' UUIDs; the name is the rule
     * id in the upper-snake spelling the registry uses, so that a
     * finding carrying the rule id resolves back to the entry.</p>
     *
     * <p>The entries are <em>off</em> by default: a scan that does not
     * ask for the MISRA standard does not run them.</p>
     *
     * @return the rule definitions, in registration order
     */
    public List<io.github.maijunsec.fathom.dfa.rule.RuleDef> ruleDefs() {
        return ruleDefsOf(config);
    }

    /**
     * The rules of a configuration as registry entries.
     *
     * <p>This is the static half of {@link #ruleDefs()}: it reads the
     * configuration and describes the rules, and it does not build a
     * single checker. That matters, because building a taint rule
     * registers its function-name families in the engine's global
     * sink-family registry - a caller that only wants to know what
     * the rules are must not change the registry.</p>
     *
     * @param config the configuration to read
     * @return the rule definitions, in registration order
     */
    public static List<io.github.maijunsec.fathom.dfa.rule.RuleDef> ruleDefsOf(
            MisraFlowRuleConfig config) {
        List<io.github.maijunsec.fathom.dfa.rule.RuleDef> out = new ArrayList<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            MisraRuleIdentity identity = MisraRuleIdentity.of(config, d);
            Class<? extends Checker> cls = classFor(d.key);
            out.add(io.github.maijunsec.fathom.dfa.rule.RuleDef.builder()
                    .id(new io.github.maijunsec.fathom.dfa.rule.RuleId(
                            uuidFor(d.key), identity.ruleName()))
                    .javaClass(cls.getName())
                    .description(identity.description())
                    .severity(identity.severity())
                    .tags(identity.standards())
                    .enabled(false)
                    .build());
        }
        return out;
    }

    /**
     * The UUID the rule with this key is registered under.
     *
     * @param key the rule's key
     * @return the rule's UUID
     */
    public static java.util.UUID uuidFor(String key) {
        switch (key) {
            case MisraFlowRuleConfig.KEY_PRECONDITION:
                return io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builtins.MISRA_CPP_0_3_2;
            case MisraFlowRuleConfig.KEY_TAINT:
                return io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builtins.MISRA_CPP_4_1_3;
            case MisraFlowRuleConfig.KEY_LIFETIME:
                return io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builtins.MISRA_CPP_6_8_1;
            case MisraFlowRuleConfig.KEY_READ_BEFORE_WRITE:
                return io.github.maijunsec.fathom.dfa.rule.RuleRegistry.Builtins.MISRA_CPP_11_6_2;
            default:
                throw new IllegalStateException(
                        "no UUID for the MISRA flow rule " + key);
        }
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
        Set<String> replaced = replacedCheckerIds(base);
        CheckerRegistry.Builder b = CheckerRegistry.builder();
        for (Checker c : base.checkers()) {
            if (!replaced.contains(c.id())) b.addInstance(c);
        }
        for (Checker c : checkers) {
            // R307: the profile is idempotent. A base that already
            // carries a MISRA rule - because the scan runner built it
            // from the rule registry - would otherwise hold the rule
            // twice, and the registry rejects a duplicate id.
            if (base.byId(c.id()) == null) b.addInstance(c);
        }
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
        MisraRuleIdentity identity = MisraRuleIdentity.of(config, d);
        Class<? extends Checker> cls = classFor(d.key);
        try {
            // Every rule class takes its identity; the identity says
            // which section the rule covers, how severe it is and
            // which families it uses. The class itself says nothing
            // but which rule it is.
            return cls.getConstructor(MisraRuleIdentity.class)
                    .newInstance(identity);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(
                    "cannot build the MISRA flow rule " + d.key
                            + " from " + cls.getName(), e);
        }
    }

    /**
     * The class that implements the rule with this key.
     *
     * <p>The rule's <em>key</em> picks the class, not its detector: two
     * rules share the taint detector (the undefined-behaviour rule and
     * the precondition rule) and they must not share a class, because
     * the scan runner instantiates a rule from its class and a rule's
     * class is what carries its identity.</p>
     *
     * <p>A rule that is added to the configuration therefore needs a
     * class of its own - which is the same bargain the built-in rules
     * make.</p>
     *
     * @param key the rule's key
     * @return the class, which has a public no-argument constructor and
     *         a public constructor taking the rule's identity
     */
    public static Class<? extends Checker> classFor(String key) {
        switch (key) {
            case MisraFlowRuleConfig.KEY_PRECONDITION:
                return MisraPreconditionChecker.class;
            case MisraFlowRuleConfig.KEY_TAINT:
                return MisraUndefinedBehaviourChecker.class;
            case MisraFlowRuleConfig.KEY_LIFETIME:
                return MisraObjectLifetimeChecker.class;
            case MisraFlowRuleConfig.KEY_READ_BEFORE_WRITE:
                return MisraObjectValueReadChecker.class;
            default:
                throw new IllegalStateException(
                        "no checker class for the MISRA flow rule " + key
                                + " (a rule needs a class the scan runner can "
                                + "instantiate)");
        }
    }
}
