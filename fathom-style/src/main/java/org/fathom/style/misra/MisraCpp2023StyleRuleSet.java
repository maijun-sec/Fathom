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
package org.fathom.style.misra;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.rules.FindingEnricher;
import org.fathom.rules.MisraCpp2023Standards;
import org.fathom.rules.RuleIdMapper;
import org.fathom.rules.RuleStandardsRegistry;
import org.fathom.rules.StandardRef;
import org.fathom.style.AliasedStyleChecker;
import org.fathom.style.StyleChecker;
import org.fathom.style.checks.AbstractStyleCheckFactory;

/**
 * The MISRA C++:2023 <b>style</b> rule set: 168 AST-only
 * rules, each implemented as a dedicated
 * {@link StyleChecker} subclass in
 * {@code org.fathom.style.checks}.
 *
 * <h2>Architecture: rule code is content-driven, mapping
 * is external</h2>
 *
 * <p>The 168 checkers are <em>not</em> named after their
 * MISRA section (no {@code MisraCpp_5_13_3}). Each one has
 * a content-derived class name (e.g.
 * {@code OctalConstantChecker},
 * {@code NoRecursionChecker}) and a content-derived rule id
 * (e.g. {@code "octal-constant"}). The mapping from
 * content-derived id to MISRA section id lives in an
 * external properties file
 * ({@code /misra-cpp-2023/misra-cpp-2023-rule-mapping.properties})
 * and is loaded by {@link RuleIdMapper}.</p>
 *
 * <p>At run time, this set wraps each semantic checker in
 * an {@link AliasedStyleChecker} whose {@code ruleId} is the
 * MISRA section id. Findings emitted by the aliased
 * wrapper therefore carry the MISRA id; the
 * {@link RuleStandardsRegistry} resolves the standards
 * (CWE / MISRA section / AUTOSAR / ...) from that id.</p>
 *
 * <h2>Rule id convention</h2>
 *
 * <p>The wrapper's id is {@code MisraCpp_<X>_<Y>_<Z>}, e.g.
 * {@code MisraCpp_5_13_3}. Findings carry the rule id plus
 * the canonical standards list
 * ({@code cwe-758}, {@code misra-cpp-2023:5.13.3}).</p>
 *
 * <h2>Adding a new standard</h2>
 *
 * <p>To map a rule to AUTOSAR C++14 (for example), edit
 * the rule mapping properties file — the rule's source
 * code does not need to change.</p>
 */
public final class MisraCpp2023StyleRuleSet {

    /** Classpath resource holding the semantic-id →
     *  standards-id mapping. */
    public static final String MAPPING_RESOURCE =
            "/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties";

    private final List<StyleChecker> checkers;
    private final RuleStandardsRegistry standards;
    private final RuleIdMapper mapper;

    /** Load the bundled style rule set, with the bundled
     *  MISRA C++:2023 standards mapping. */
    public MisraCpp2023StyleRuleSet() {
        this(MisraCpp2023Standards.Holder.INSTANCE,
                RuleIdMapper.loadFromResource(MAPPING_RESOURCE));
    }

    /** Load the style rule set with a custom standards
     *  registry and a custom rule-id mapper. Useful for
     *  tests and for non-MISRA deployments. */
    public MisraCpp2023StyleRuleSet(RuleStandardsRegistry standards,
                                     RuleIdMapper mapper) {
        this.standards = standards;
        this.mapper = mapper == null ? RuleIdMapper.empty() : mapper;
        this.checkers = List.copyOf(buildAll());
    }

    /** The number of style rules loaded. */
    public int size() { return checkers.size(); }

    /** The loaded style checkers (already wrapped with
     *  their MISRA rule id), in declaration order. */
    public List<StyleChecker> checkers() { return checkers; }

    /** The rule ids (in MISRA form, e.g.
     *  {@code MisraCpp_5_13_3}), in declaration order. */
    public List<String> ruleIds() {
        List<String> out = new ArrayList<>(checkers.size());
        for (StyleChecker c : checkers) out.add(c.ruleId());
        return out;
    }

    /** The semantic id of each rule, in the same order
     *  as {@link #checkers()}. The semantic id is the
     *  content-derived id (e.g. {@code "octal-constant"}),
     *  the underlying checker's canonical name. */
    public List<String> semanticIds() {
        List<String> out = new ArrayList<>(checkers.size());
        for (StyleChecker c : checkers) {
            String delegateId = c.ruleId();
            if (c instanceof AliasedStyleChecker ac) {
                delegateId = ac.delegate().ruleId();
            }
            out.add(delegateId);
        }
        return out;
    }

    /**
     * Run every loaded style checker against {@code tu}
     * and forward findings to {@code reporter}. Each
     * checker's {@link StyleChecker#check} is invoked in
     * turn. Findings are post-processed through
     * {@link FindingEnricher#enrich} to attach the
     * canonical standards (CWE / MISRA section) from
     * {@link RuleStandardsRegistry}.
     */
    public void run(IASTTranslationUnit tu, FindingReporter reporter) {
        if (tu == null) throw new IllegalArgumentException("tu is null");
        if (reporter == null) throw new IllegalArgumentException("reporter is null");
        if (checkers.isEmpty()) return;
        for (StyleChecker c : checkers) {
            FindingReporter perRule = new FindingReporter();
            c.check(tu, perRule);
            for (Finding f : perRule.findings()) {
                reporter.report(enrich(c.ruleId(), f));
            }
        }
    }

    private Finding enrich(String ruleId, Finding f) {
        List<String> standards = FindingEnricher.enrich(
                ruleId, null, f.standards(), this.standards);
        String rid = f.ruleId() == null ? ruleId : f.ruleId();
        return new Finding(
                f.kind(), f.severity(), f.message(),
                f.function(), f.atInstruction(), f.location(),
                f.counterexample(), rid, standards);
    }

    // ──────────────────── rule construction ────────────────────
    //
    // For every rule in {@link AbstractStyleCheckFactory}:
    //   1. instantiate the semantic checker;
    //   2. look up its MISRA id via {@link RuleIdMapper};
    //   3. wrap it in an {@link AliasedStyleChecker} so
    //      {@link #ruleIds()} returns the MISRA id and the
    //      resulting findings are attributed to that id.
    //
    // Rules without a mapping are exposed with their
    // semantic id (so a non-MISRA deployment still gets
    // the same set of checkers, just under different ids).

    private List<StyleChecker> buildAll() {
        List<StyleChecker> out = new ArrayList<>();
        for (StyleChecker semantic : AbstractStyleCheckFactory.all()) {
            String semId = semantic.ruleId();
            List<String> standards = mapper.standardsFor(semId);
            if (standards.isEmpty()) {
                // No mapping — pass the semantic checker
                // through as-is.
                out.add(semantic);
                continue;
            }
            // Use the first mapping as the canonical id
            // for the wrapper. Additional mappings are
            // still recorded in the standards registry
            // (the registry resolves them by rule id).
            String misraId = standards.get(0);
            String misraName = semantic.ruleName();
            // Prepend "MISRA Rule X.Y.Z" so the wrapper
            // carries a human-readable description that
            // matches the standards document.
            String section = misraId.replace("MisraCpp_", "")
                    .replace("_", ".");
            String wrapperName = "MISRA Rule " + section
                    + ": " + misraName;
            out.add(new AliasedStyleChecker(
                    semantic, misraId, wrapperName));
        }
        return out;
    }

    /**
     * Diagnostic: dump the semantic id → MISRA id mapping
     * for every loaded rule, in declaration order. Useful
     * for the test suite and for documentation.
     */
    public List<Map.Entry<String, String>> mappings() {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        for (StyleChecker c : checkers) {
            String semId = c.ruleId();
            String canonical;
            if (c instanceof AliasedStyleChecker ac) {
                semId = ac.delegate().ruleId();
                canonical = c.ruleId();
            } else {
                canonical = c.ruleId();
            }
            out.add(Map.entry(semId, canonical));
        }
        return out;
    }

    /**
     * Diagnostics: the rule's reverse-mapping (rule id ->
     * standards). Used by the test suite to verify the
     * mapping file is in sync with the rule set.
     */
    public List<StandardRef> standardsFor(String ruleId) {
        return standards == null ? List.of() : standards.standardsFor(ruleId);
    }
}
