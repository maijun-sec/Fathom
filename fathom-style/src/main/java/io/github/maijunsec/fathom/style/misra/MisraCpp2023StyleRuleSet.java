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
package io.github.maijunsec.fathom.style.misra;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.rules.RuleIdMapper;
import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;
import io.github.maijunsec.fathom.style.ast.AstRuleSet;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * The MISRA C++:2023 view of the AST rule set.
 *
 * <p>The rule set itself is standards-neutral: a rule's source never names a
 * standard, and the standards it belongs to are resolved from an external
 * mapping at run time. This class is the view that resolves the MISRA
 * C++:2023 mapping and reports the section id of every rule alongside the
 * finding.</p>
 *
 * <p>Two mappings are in play:</p>
 * <ul>
 *   <li>the standards registry ({@code /ast-standards.properties}) says which
 *       standards a rule belongs to, keyed by the content-derived id. Its
 *       MISRA C++:2023 section comes from the standard itself;</li>
 *   <li>the rule-id mapping ({@code /misra-cpp-2023/misra-cpp-2023-rule-mapping.properties})
 *       is the legacy file whose section assignments disagree with the
 *       standard; it is the data-flow side's input and this view does not
 *       read it.</li>
 * </ul>
 */
public final class MisraCpp2023StyleRuleSet {

    /**
     * The classpath resource holding the legacy rule-id mapping.
     *
     * <p>This file is the data-flow side's input, and the section it assigns
     * to a rule disagrees with the standard itself on a hundred of its two
     * hundred and twenty-six entries. This view therefore takes the section
     * from the standards registry, which is generated from the standard -
     * see {@link AstRuleSet#misraCppMapper(RuleStandardsRegistry)}.</p>
     */
    public static final String MAPPING_RESOURCE =
            "/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties";

    /** The classpath resource holding the standards registry. */
    public static final String STANDARDS_RESOURCE =
            "/ast-standards.properties";

    private final AstRuleSet ruleSet;
    private final RuleIdMapper mapper;

    /** Load the bundled rule set with the bundled mappings. */
    public MisraCpp2023StyleRuleSet() {
        this(new AstCheckerRegistry().builtins(), defaultStandards());
    }

    /** Load the bundled rule set with the bundled standards registry. */
    private MisraCpp2023StyleRuleSet(AstCheckerRegistry registry,
                                     RuleStandardsRegistry standards) {
        this(registry, standards, AstRuleSet.misraCppMapper(standards));
    }

    /** The bundled standards registry. */
    private static RuleStandardsRegistry defaultStandards() {
        return RuleStandardsRegistry.loadFromResource(STANDARDS_RESOURCE);
    }

    /** Load the rule set with custom mappings. */
    public MisraCpp2023StyleRuleSet(AstCheckerRegistry registry,
                                    RuleStandardsRegistry standards,
                                    RuleIdMapper mapper) {
        this.mapper = mapper == null ? RuleIdMapper.empty() : mapper;
        this.ruleSet = new AstRuleSet(registry, standards, this.mapper);
    }

    /** The number of rules in the set. */
    public int size() { return ruleSet.size(); }

    /** The rule ids, in registration order. */
    public List<String> ruleIds() { return ruleSet.ruleIds(); }

    /** The rules, in registration order. */
    public List<AstChecker> checkers() { return ruleSet.checkers(); }

    /**
     * Run every rule against {@code tu} and forward the findings to
     * {@code reporter}.
     *
     * <p>Every finding carries the rule's content-derived id plus the
     * standards it belongs to - the MISRA C++:2023 section, the MISRA C:2012
     * section, the CWE, and the Juliet family - so one finding answers
     * "which standard says this is wrong" without the rule's source knowing
     * any standard.</p>
     */
    public void run(IASTTranslationUnit tu, FindingReporter reporter) {
        ruleSet.run(tu, "<inline>", reporter);
    }

    /** Run every rule against {@code tu} and report the findings. */
    public int run(IASTTranslationUnit tu, String file, FindingReporter reporter) {
        return ruleSet.run(tu, file, reporter);
    }

    /**
     * The MISRA C++:2023 section of a rule, or {@code ""} when the rule has
     * none.
     */
    public String misraSectionFor(String ruleId) {
        String first = mapper.firstStandardFor(ruleId);
        if (first == null) return "";
        String prefix = "MisraCpp_";
        if (!first.startsWith(prefix)) return first;
        return first.substring(prefix.length()).replace('_', '.');
    }

    /**
     * The mapping from every rule to the MISRA C++:2023 section it covers.
     *
     * <p>Diagnostic: the inventory and the registry are checked against each
     * other with this, so a rule that is registered but not mapped is
     * visible instead of silent.</p>
     */
    public Map<String, String> mappings() {
        Map<String, String> out = new LinkedHashMap<>();
        for (AstChecker c : ruleSet.checkers()) {
            out.put(c.ruleId(), misraSectionFor(c.ruleId()));
        }
        return out;
    }

    /**
     * The rules that cover a given MISRA C++:2023 section.
     */
    public List<String> rulesForSection(String section) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, String> e : mappings().entrySet()) {
            if (e.getValue().equals(section)) out.add(e.getKey());
        }
        return out;
    }
}
