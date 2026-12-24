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
package io.github.maijunsec.fathom.scan;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import io.github.maijunsec.fathom.dfa.rule.RuleDef;
import io.github.maijunsec.fathom.dfa.rule.RuleId;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.rules.RuleIdMapper;
import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;
import io.github.maijunsec.fathom.rules.StandardRef;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;
import io.github.maijunsec.fathom.style.ast.AstRuleSet;

/**
 * R310: the AST rule set, as rules the scan entry point knows about.
 *
 * <h2>What was missing</h2>
 * <p>The AST track holds 350 rules ({@code /ast-rule-catalog.txt}), and they
 * ran - but only through their own entry point, {@code fathom-ast-scan}.
 * The main scan, {@code fathom-scan}, could not reach them at all: the rule
 * registry knew nothing about them, so a finding they produced had no rule
 * to resolve to, and the report could not say which guideline it broke.
 * A rule nobody can select is a rule nobody can measure.</p>
 *
 * <h2>What this class does</h2>
 * <p>It gives every AST rule a {@link RuleDef}, so the rule becomes a
 * first-class rule of the scan: it can be named on the command line, it is
 * advertised in the report, and a finding it produces resolves back to it.</p>
 *
 * <h2>The three names a rule has</h2>
 * <ul>
 *   <li>the <b>content id</b> ({@code "octal-constant"}) - what the rule
 *       itself calls itself, and what {@code fathom-ast-scan} prints;</li>
 *   <li>the <b>rule name</b> ({@code "AST_OCTAL_CONSTANT"}) - what the
 *       report and the CLI use. The prefix is not decoration: six of the
 *       content ids spell a rule the data-flow track already has
 *       ({@code memory-leak}, {@code use-after-free}, {@code double-free},
 *       {@code infinite-loop}, {@code dangerous-function},
 *       {@code free-non-heap}), and the registry refuses two rules with one
 *       name. The prefix says which track a rule belongs to, and it keeps
 *       the two tracks' names apart;</li>
 *   <li>the <b>UUID</b> - derived from the content id, so it is stable
 *       across versions and across machines without a table of constants to
 *       keep in sync.</li>
 * </ul>
 *
 * <h2>Where the standards come from</h2>
 * <p>A rule's source never names a standard. The mapping from a content id
 * to the guidelines it covers lives in {@code /ast-standards.properties},
 * and it is what this class reads to fill the rule's
 * {@link RuleDef#standards()}. Those standards travel to the report as the
 * rule's tags, so a consumer can route a finding by the guideline it
 * breaks. They deliberately do <em>not</em> go into the rule's
 * {@code cwe} / {@code tags}: those are what the legacy weakness fallback
 * matches a {@code fathom:CWE-XXX} finding against, and an AST rule must
 * not claim findings it did not produce.</p>
 */
public final class AstRules {

    /** The namespace the AST rule UUIDs are derived from. */
    public static final String NAMESPACE = "fathom:ast:";

    /** The prefix every AST rule name carries. */
    public static final String NAME_PREFIX = "AST_";

    private AstRules() {
    }

    // ─────────────────────────── the catalogue ───────────────────────────

    /**
     * The AST rules, with their metadata.
     *
     * <p>Built once and shared: the catalogue is a function of the classpath
     * and of the bundled mapping files, so building it twice would only
     * cost time.</p>
     */
    public static final class Catalog {

        private final List<AstChecker> checkers;
        private final Map<String, AstChecker> byContentId;
        private final Map<String, RuleDef> defsByContentId;
        private final Map<String, String> contentIdByUuid;
        private final RuleStandardsRegistry standards;

        Catalog(List<AstChecker> checkers,
                Map<String, AstChecker> byContentId,
                Map<String, RuleDef> defsByContentId,
                Map<String, String> contentIdByUuid,
                RuleStandardsRegistry standards) {
            this.checkers = Collections.unmodifiableList(checkers);
            this.byContentId = Collections.unmodifiableMap(byContentId);
            this.defsByContentId = Collections.unmodifiableMap(defsByContentId);
            this.contentIdByUuid = Collections.unmodifiableMap(contentIdByUuid);
            this.standards = standards;
        }

        /** Every AST rule, in registration order. */
        public List<AstChecker> checkers() { return checkers; }

        /** The rule with the given content id, or {@code null}. */
        public AstChecker checker(String contentId) {
            return contentId == null ? null : byContentId.get(contentId);
        }

        /** The rule definition with the given content id, or {@code null}. */
        public RuleDef def(String contentId) {
            return contentId == null ? null : defsByContentId.get(contentId);
        }

        /** The content id of the rule with the given UUID, or {@code null}. */
        public String contentIdOf(UUID uuid) {
            return uuid == null ? null : contentIdByUuid.get(uuid.toString());
        }

        /** The standards registry the rules were described with. */
        public RuleStandardsRegistry standards() { return standards; }
    }

    private static volatile Catalog CATALOG;

    /** The catalogue, built on first use. */
    public static Catalog catalog() {
        Catalog c = CATALOG;
        if (c != null) return c;
        synchronized (AstRules.class) {
            if (CATALOG != null) return CATALOG;
            CATALOG = build();
            return CATALOG;
        }
    }

    private static Catalog build() {
        RuleStandardsRegistry standards = RuleStandardsRegistry.loadFromResource(
                AstRuleSet.STANDARDS_RESOURCE);
        AstCheckerRegistry registry = new AstCheckerRegistry().builtins();
        AstRuleSet ruleSet = new AstRuleSet(registry, standards, RuleIdMapper.empty());

        List<AstChecker> checkers = new ArrayList<>();
        Map<String, AstChecker> byContentId = new LinkedHashMap<>();
        Map<String, RuleDef> defsByContentId = new LinkedHashMap<>();
        Map<String, String> contentIdByUuid = new LinkedHashMap<>();

        for (AstChecker checker : ruleSet.checkers()) {
            String contentId = checker.ruleId();
            if (contentId == null || contentId.isBlank()) continue;
            checkers.add(checker);
            byContentId.put(contentId, checker);

            RuleDef def = RuleDef.builder()
                    .id(new RuleId(uuidOf(contentId), ruleName(contentId)))
                    .javaClass(checker.getClass().getName())
                    .description(descriptionOf(checker, standards))
                    .severity(checker.severity())
                    .type(IssueType.CODE_SMELL)
                    .standards(standardsOf(contentId, standards))
                    // Off by default: a scan that does not ask for the AST
                    // track must not start reporting 350 rules' worth of
                    // findings. The rules are *known*, which is what makes
                    // them selectable.
                    .enabled(false)
                    .build();
            defsByContentId.put(contentId, def);
            contentIdByUuid.put(def.id().uuid().toString(), contentId);
        }
        return new Catalog(checkers, byContentId, defsByContentId,
                contentIdByUuid, standards);
    }

    // ─────────────────────────── the names ───────────────────────────

    /**
     * The rule name of an AST rule: the content id, upper-cased, with the
     * dashes turned into underscores, and the track's prefix in front.
     *
     * @param contentId the content-derived rule id
     * @return the rule's name in the registry
     */
    public static String ruleName(String contentId) {
        if (contentId == null) return NAME_PREFIX;
        StringBuilder sb = new StringBuilder(NAME_PREFIX);
        for (int i = 0; i < contentId.length(); i++) {
            char c = contentId.charAt(i);
            if (c == '-' || c == '.' || c == ' ' || c == '/') c = '_';
            sb.append(Character.toUpperCase(c));
        }
        return sb.toString();
    }

    /**
     * The UUID of an AST rule, derived from its content id.
     *
     * <p>Derived rather than tabulated: the content id is the rule's own
     * name and never changes, so the UUID derived from it never changes
     * either - and there is no table of 350 constants to keep in sync with
     * the catalogue.</p>
     *
     * @param contentId the content-derived rule id
     * @return the rule's UUID
     */
    public static UUID uuidOf(String contentId) {
        String key = NAMESPACE + (contentId == null ? "" : contentId);
        return UUID.nameUUIDFromBytes(key.getBytes(StandardCharsets.UTF_8));
    }

    // ─────────────────────────── the rules ───────────────────────────

    /** Every AST rule definition, in registration order. */
    public static List<RuleDef> defs() {
        return List.copyOf(catalog().defsByContentId.values());
    }

    /** The rule definition of one AST rule, or {@code null}. */
    public static RuleDef def(String contentId) {
        return catalog().def(contentId);
    }

    /**
     * Whether a rule is an AST rule.
     *
     * <p>The answer comes from the catalogue's own set of checker classes,
     * so it costs a map lookup rather than a class load.</p>
     */
    public static boolean isAstRule(RuleDef def) {
        if (def == null) return false;
        return defsByClass().containsKey(def.javaClass());
    }

    private static volatile Map<String, RuleDef> defsByClass;

    private static Map<String, RuleDef> defsByClass() {
        Map<String, RuleDef> m = defsByClass;
        if (m != null) return m;
        synchronized (AstRules.class) {
            if (defsByClass != null) return defsByClass;
            Map<String, RuleDef> out = new LinkedHashMap<>();
            for (RuleDef def : catalog().defsByContentId.values()) {
                out.put(def.javaClass(), def);
            }
            defsByClass = out;
            return out;
        }
    }

    /**
     * The content id of an AST rule definition, or {@code null} when the
     * definition is not an AST rule.
     */
    public static String contentIdOf(RuleDef def) {
        if (def == null) return null;
        RuleDef ast = defsByClass().get(def.javaClass());
        if (ast == null) return null;
        return catalog().contentIdOf(ast.id().uuid());
    }

    // ─────────────────────────── running them ───────────────────────────

    /**
     * A rule set holding only the named AST rules.
     *
     * @param contentIds the content ids of the rules to run
     * @return the rule set, ready to walk a translation unit
     */
    public static AstRuleSet ruleSet(Set<String> contentIds) {
        Catalog catalog = catalog();
        AstCheckerRegistry registry = new AstCheckerRegistry();
        if (contentIds == null || contentIds.isEmpty()) {
            for (AstChecker c : catalog.checkers()) registry.register(c);
        } else {
            for (String id : contentIds) {
                AstChecker c = catalog.checker(id);
                if (c != null) registry.register(c);
            }
        }
        return new AstRuleSet(registry, catalog.standards(),
                AstRuleSet.misraCppMapper(catalog.standards()));
    }

    // ─────────────────────────── the metadata ───────────────────────────

    /** The standards a rule belongs to, in canonical form. */
    private static List<String> standardsOf(String contentId,
                                            RuleStandardsRegistry standards) {
        List<String> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (StandardRef ref : standards.standardsFor(contentId)) {
            String canonical = ref.canonical();
            if (seen.add(canonical)) out.add(canonical);
        }
        return List.copyOf(out);
    }

    /**
     * The rule's description: its own name, plus the MISRA C++:2023
     * section it covers when it covers one.
     */
    private static String descriptionOf(AstChecker checker,
                                        RuleStandardsRegistry standards) {
        String name = checker.ruleName();
        for (StandardRef ref : standards.standardsFor(checker.ruleId())) {
            if ("misra-cpp-2023".equals(ref.id())) {
                return name + " (MISRA C++:2023 " + ref.section() + ")";
            }
        }
        return name;
    }
}
