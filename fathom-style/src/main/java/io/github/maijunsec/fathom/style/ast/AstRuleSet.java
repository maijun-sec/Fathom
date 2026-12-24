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
package io.github.maijunsec.fathom.style.ast;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.rules.FindingEnricher;
import io.github.maijunsec.fathom.rules.RuleIdMapper;
import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;

/**
 * The AST rule set: the entry point that loads the checkers, runs them over
 * one translation unit, and enriches the findings with the standards the
 * rules belong to.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstCheckerRegistry.java}
 * (loading) and {@code plumb-style/src/main/java/org/plumb/style/AstDispatcher.java}
 * (the single walk), combined into the facade shape Fathom's
 * {@code MisraCpp2023StyleRuleSet} already uses.</p>
 *
 * <h2>Standards mapping</h2>
 * <p>A rule's source code never names a standard. The mapping from a
 * content-derived rule id to the standards it belongs to lives in an external
 * properties file, loaded through {@link RuleIdMapper} and
 * {@link RuleStandardsRegistry}. The enrichment step at the end of a run
 * attaches the resolved standards to every finding.</p>
 */
public final class AstRuleSet {

    /**
     * The bundled standards registry resource.
     *
     * <p>Keyed by the content-derived rule id, so this is the AST rule
     * mapping - not the MISRA C++ file, whose keys are the standards-derived
     * {@code MisraCpp_X_Y_Z} ids.</p>
     */
    public static final String STANDARDS_RESOURCE =
            "/ast-standards.properties";

    /**
     * The bundled soundness resource.
     *
     * <p>Records, for every rule, whether its verdict follows from the syntax
     * tree alone ({@link RuleSoundness#SOUND}), whether it is a syntactic
     * stand-in for a weakness that needs a value or a flow fact
     * ({@link RuleSoundness#SHAPE}), or whether the weakness belongs to the
     * dataflow track ({@link RuleSoundness#DFA}).</p>
     */
    public static final String SOUNDNESS_RESOURCE =
            "/ast-rule-soundness.properties";

    /**
     * The bundled rule-id mapping resource.
     *
     * <p>This is the legacy mapping file: the section it assigns to a rule
     * disagrees with the standard itself on a hundred of its two hundred and
     * twenty-six entries, so this rule set does not read it. The section a
     * rule claims comes from the standards registry, which is generated from
     * the standard - see {@link #misraCppMapper(RuleStandardsRegistry)}.
     * The file stays where it is: it is the data-flow side's input.</p>
     */
    public static final String MAPPING_RESOURCE =
            "/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties";

    /** The standards id of the MISRA C++:2023 guidelines. */
    private static final String MISRA_CPP_2023 = "misra-cpp-2023";

    /** The soundness classes, loaded once. */
    private static Map<String, RuleSoundness> SOUNDNESS_CACHE;

    /**
     * The MISRA C++:2023 rule-id mapping, built from the standards registry.
     *
     * <p>The registry carries the section of every rule that has one, taken
     * from the standard; this turns those sections into the
     * {@code MisraCpp_X_Y_Z} ids the enrichment step and the reports use.</p>
     *
     * @param standards the standards registry to read the sections from
     * @return a mapper from a content-derived rule id to its MISRA C++:2023 id
     */
    public static RuleIdMapper misraCppMapper(RuleStandardsRegistry standards) {
        Map<String, List<String>> map = new java.util.LinkedHashMap<>();
        if (standards != null) {
            for (String ruleId : standards.ruleIds()) {
                for (io.github.maijunsec.fathom.rules.StandardRef ref : standards.standardsFor(ruleId)) {
                    if (!MISRA_CPP_2023.equals(ref.id())) continue;
                    map.put(ruleId, List.of("MisraCpp_" + ref.section().replace('.', '_')));
                    break;
                }
            }
        }
        return new RuleIdMapper(map);
    }

    /** The bundled standards registry. */
    private static RuleStandardsRegistry defaultStandards() {
        return RuleStandardsRegistry.loadFromResource(STANDARDS_RESOURCE);
    }

    private final List<AstChecker> checkers;
    private final RuleStandardsRegistry standards;
    private final RuleIdMapper mapper;
    private final AstDispatcher dispatcher = new AstDispatcher();

    /** The default rule set: every checker on the classpath. */
    public AstRuleSet() {
        this(new AstCheckerRegistry().builtins(), defaultStandards());
    }

    /** The default rule set with the bundled standards registry. */
    private AstRuleSet(AstCheckerRegistry registry, RuleStandardsRegistry standards) {
        this(registry, standards, misraCppMapper(standards));
    }

    /** The default rule set with an explicit standards registry. */
    public AstRuleSet(RuleStandardsRegistry standards) {
        this(new AstCheckerRegistry().builtins(), standards,
                misraCppMapper(standards));
    }

    /** The default rule set with the bundled standards registry and the
     *  bundled rule-id mapping. */
    public AstRuleSet(RuleStandardsRegistry standards, RuleIdMapper mapper) {
        this(new AstCheckerRegistry().builtins(), standards, mapper);
    }

    /** A rule set built from an explicit registry. */
    public AstRuleSet(AstCheckerRegistry registry) {
        this(registry, RuleStandardsRegistry.empty(), RuleIdMapper.empty());
    }

    /** A rule set built from an explicit registry and standards mapping. */
    public AstRuleSet(AstCheckerRegistry registry,
                      RuleStandardsRegistry standards,
                      RuleIdMapper mapper) {
        this.standards = standards == null ? RuleStandardsRegistry.empty() : standards;
        this.mapper = mapper == null ? RuleIdMapper.empty() : mapper;
        List<AstChecker> all = new ArrayList<>();
        if (registry != null) {
            for (AstChecker c : registry.enabledList()) {
                all.add(c);
                dispatcher.register(c);
            }
        }
        this.checkers = List.copyOf(all);
    }

    /** The number of rules in the set. */
    public int size() { return checkers.size(); }

    /** The rule ids in the set, in registration order. */
    public List<String> ruleIds() {
        List<String> out = new ArrayList<>(checkers.size());
        for (AstChecker c : checkers) out.add(c.ruleId());
        return out;
    }

    /** The checkers in the set, in registration order. */
    public List<AstChecker> checkers() { return checkers; }

    /**
     * The soundness class of every rule, keyed by rule id.
     *
     * @return the class of every rule the resource names
     */
    public static Map<String, RuleSoundness> soundnessClasses() {
        Map<String, RuleSoundness> cached = SOUNDNESS_CACHE;
        if (cached != null) return cached;
        try {
            cached = RuleSoundness.loadAll(SOUNDNESS_RESOURCE);
        } catch (java.io.IOException e) {
            cached = java.util.Collections.emptyMap();
        }
        SOUNDNESS_CACHE = cached;
        return cached;
    }

    /**
     * The soundness class of one rule.
     *
     * @param ruleId the content-derived rule id
     * @return the class, or {@code null} when the rule is not classified
     */
    public static RuleSoundness soundnessOf(String ruleId) {
        if (ruleId == null) return null;
        return soundnessClasses().get(ruleId);
    }

    /**
     * How many rules of each soundness class the rule set holds.
     *
     * @return the number of rules per class
     */
    public Map<RuleSoundness, Integer> soundnessCounts() {
        Map<RuleSoundness, Integer> counts = new LinkedHashMap<>();
        for (RuleSoundness value : RuleSoundness.values()) {
            counts.put(value, 0);
        }
        Map<String, RuleSoundness> classes = soundnessClasses();
        for (AstChecker c : checkers) {
            RuleSoundness value = classes.get(c.ruleId());
            if (value != null) {
                counts.merge(value, 1, Integer::sum);
            }
        }
        return counts;
    }

    /**
     * Run the rule set over one translation unit.
     *
     * @param tu       the translation unit
     * @param file     the file it came from (for the finding locations)
     * @param reporter where the findings go
     * @return the number of findings produced
     */
    public int run(IASTTranslationUnit tu, String file, FindingReporter reporter) {
        return run(tu, file, null, reporter);
    }

    /**
     * Run the rule set over one translation unit, with the source text.
     *
     * <p>The source text is handed to the rules through the
     * {@link StyleContext}, so a rule about the raw shape of the file (its
     * comments, its indentation) sees the same text whether the unit came from
     * disk or from a string.</p>
     *
     * @param tu       the translation unit
     * @param file     the file it came from (for the finding locations)
     * @param source   the source text, or {@code null} when it is not available
     * @param reporter where the findings go
     * @return the number of findings produced
     */
    public int run(IASTTranslationUnit tu, String file, String source,
                   FindingReporter reporter) {
        if (tu == null) throw new IllegalArgumentException("tu is null");
        if (reporter == null) throw new IllegalArgumentException("reporter is null");
        if (checkers.isEmpty()) return 0;

        StyleContext ctx = new StyleContext(tu, file, source);
        dispatcher.run(ctx);

        int count = 0;
        for (Finding f : ctx.findings()) {
            String rid = f.ruleId() == null ? ctx.currentRule() : f.ruleId();
            List<String> std = FindingEnricher.enrich(rid, null, f.standards(), standards);
            reporter.report(new Finding(
                    f.kind(), f.severity(), f.message(),
                    f.function(), f.atInstruction(), f.location(),
                    f.counterexample(), rid, std));
            count++;
        }
        return count;
    }

    /** Run the rule set over one translation unit. */
    public int run(IASTTranslationUnit tu, FindingReporter reporter) {
        String file = null;
        try {
            file = tu.getFilePath();
        } catch (RuntimeException ex) {
            file = "<unknown>";
        }
        return run(tu, file, reporter);
    }

    /**
     * The standards resolved for a rule id.
     *
     * <p>The rule-id mapper's mapping is applied first (so a rule that is
     * listed under a MISRA section is attributed to that section), then the
     * standards registry's own mapping.</p>
     */
    public List<String> standardsFor(String ruleId) {
        List<String> out = new ArrayList<>();
        if (mapper != null) out.addAll(mapper.standardsFor(ruleId));
        if (standards != null) {
            for (io.github.maijunsec.fathom.rules.StandardRef r : standards.standardsFor(ruleId)) {
                String c = r.canonical();
                if (!out.contains(c)) out.add(c);
            }
        }
        return List.copyOf(out);
    }

    /**
     * The semantic id -&gt; standards-id mapping for every rule in the set.
     *
     * <p>Diagnostic: the inventory and the registry are checked against each
     * other with this, so a rule that is registered but not mapped is
     * visible instead of silent.</p>
     */
    public Map<String, List<String>> mapping() {
        Map<String, List<String>> out = new java.util.LinkedHashMap<>();
        for (AstChecker c : checkers) {
            out.put(c.ruleId(), standardsFor(c.ruleId()));
        }
        return out;
    }
}
