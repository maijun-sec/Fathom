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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.rule.RuleDef;
import io.github.maijunsec.fathom.dfa.rule.RuleId;
import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.reporter.Finding;

/**
 * R309: the rule a finding belongs to.
 *
 * <h2>Why this is a question of its own</h2>
 *
 * <p>A finding says two different things, and the report needs both.</p>
 *
 * <ul>
 *   <li>The <b>rule id</b> says which rule the defect is reported
 *       under. It is the contract: a baseline file keys on it, a
 *       suppression file keys on it, a dashboard routes on it.</li>
 *   <li>The <b>producer</b> says which detector saw the defect. It is
 *       a fact about the analysis, and only the analysis can state
 *       it.</li>
 * </ul>
 *
 * <p>The two come apart in two ways. Several rules can cover one
 * weakness - the detailed checker and the narrow whitelist checker
 * both cover CWE-476 - and then a weakness name says nothing about
 * which of them found the defect. And one detector can report under
 * several ids - the production overflow checker reports
 * {@code IntegerOverflowOverflow} and
 * {@code IntegerOverflowUnderflow} - and then the reported id names
 * neither the detector nor the rule behind it.</p>
 *
 * <p>So the rule is resolved from the <b>producer</b> first, and the
 * weakness name is only the last resort: it is a fallback for a
 * finding that no detector produced (an AST-only style rule), not
 * the primary answer for one that a detector did.</p>
 *
 * <h2>The order</h2>
 *
 * <ol>
 *   <li>The finding names a rule outright - its UUID.</li>
 *   <li>The detector that produced the finding:
 *       <ol>
 *         <li>a rule that <b>claims</b> the detector
 *             ({@link RuleDef#checkerIdOverride()}) owns it - that is
 *             a user saying "this detector is my rule";</li>
 *         <li>otherwise the rule whose Java class is the detector's
 *             class - one detector, one rule.</li>
 *       </ol>
 *   </li>
 *   <li>The finding names a rule by name.</li>
 *   <li>The legacy weakness token ("fathom:CWE-476") - the last
 *       resort, and the only answer for a finding that no detector
 *       produced.</li>
 * </ol>
 *
 * <p>Among the rules that could own a finding, the ones the scan
 * <b>ran</b> come first: a rule that is off, or that a standard
 * replaced, cannot be the rule that found this.</p>
 */
public final class RuleAttribution {

    private RuleAttribution() {
    }

    /**
     * The rule that owns a finding.
     *
     * @param rules   the rules the scan knows about
     * @param registry the detectors the scan ran
     * @param active  the rules the scan ran
     * @param f       the finding
     * @return the rule, or {@code null} when no rule owns the finding
     */
    public static RuleDef resolve(RuleRegistry rules, CheckerRegistry registry,
                                  Set<RuleId> active, Finding f) {
        if (rules == null || f == null) return null;
        String findingId = f.ruleId();

        // 1. The finding names a rule outright.
        if (findingId != null) {
            for (RuleDef d : rules.rules()) {
                if (d.id().uuid().toString().equals(findingId)) return d;
            }
        }

        // 2. The detector that produced the finding.
        Checker producer = producerOf(registry, f);
        if (producer != null) {
            RuleDef claimed = claimedBy(rules, active, producer.id(), findingId);
            if (claimed != null) return claimed;
            RuleDef byClass = ruleOfClass(rules, active,
                    producer.getClass().getName(), findingId);
            if (byClass != null) return byClass;
        }

        // 3. The finding names a rule by name.
        if (findingId != null) {
            for (RuleDef d : rules.rules()) {
                if (d.id().name().equalsIgnoreCase(findingId)) return d;
            }
        }

        // 4. The legacy weakness token - the last resort.
        return legacyByWeakness(rules, active, findingId);
    }

    /**
     * The detector that produced a finding.
     *
     * <p>The finding carries the producer's id (R309). A finding from
     * before that - or one that a detector reported under its own id
     * - is recognised by the id it carries, when that id names a
     * detector of the scan.</p>
     */
    private static Checker producerOf(CheckerRegistry registry, Finding f) {
        if (registry == null) return null;
        String producerId = f.producerId();
        if (producerId == null) producerId = f.ruleId();
        if (producerId == null) return null;
        return registry.byId(producerId);
    }

    /**
     * The rule that claims a detector.
     *
     * <p>A rule may declare the detector it stands for
     * ({@link RuleDef#checkerIdOverride()}): a user who wants a
     * detector reported under their own rule says so there, and that
     * statement wins over the class the detector happens to
     * implement.</p>
     *
     * <p>Only a rule that ran can own a finding - a rule that is off,
     * or that a standard replaced, is not the rule that found
     * this.</p>
     */
    private static RuleDef claimedBy(RuleRegistry rules, Set<RuleId> active,
                                     String detectorId, String findingId) {
        List<RuleDef> claims = new ArrayList<>();
        for (RuleDef d : rules.rules()) {
            if (d.checkerIdOverride().map(detectorId::equals).orElse(false)) {
                claims.add(d);
            }
        }
        if (claims.isEmpty()) return null;
        for (RuleDef d : claims) {
            if (active.contains(d.id())) {
                if (matchesName(d, findingId)) return d;
            }
        }
        for (RuleDef d : claims) {
            if (active.contains(d.id())) return d;
        }
        return null;
    }

    /**
     * The rule whose Java class is the detector's class.
     *
     * <p>One detector, one rule - that is the shape of the built-in
     * rule set. When several rules share the class (a user declared
     * a second rule over the same detector), the finding's own id
     * picks one, and the UUID breaks a remaining tie, so the answer
     * does not depend on the registry's iteration order.</p>
     */
    private static RuleDef ruleOfClass(RuleRegistry rules, Set<RuleId> active,
                                       String className, String findingId) {
        List<RuleDef> candidates = new ArrayList<>();
        for (RuleDef d : rules.rules()) {
            if (d.javaClass().equals(className)) candidates.add(d);
        }
        if (candidates.isEmpty()) return null;
        List<RuleDef> pool = new ArrayList<>();
        for (RuleDef d : candidates) {
            if (active.contains(d.id())) pool.add(d);
        }
        // A rule that did not run cannot own the finding; if none of
        // them ran, the class is not in this scan and the finding
        // belongs to no rule of it.
        if (pool.isEmpty()) return null;
        for (RuleDef d : pool) {
            if (matchesName(d, findingId)) return d;
        }
        return pool.stream()
                .min(Comparator.comparing(d -> d.id().uuid().toString()))
                .orElse(null);
    }

    /**
     * The legacy weakness token: the finding says
     * "fathom:CWE-476", and the rule that is <em>about</em> CWE-476
     * owns it.
     *
     * <p>This is the answer for a finding that no detector produced.
     * For a finding a detector did produce, the detector is the
     * better answer - two rules can cover one weakness, and the
     * weakness does not say which of them found the defect.</p>
     */
    private static RuleDef legacyByWeakness(RuleRegistry rules,
                                            Set<RuleId> active,
                                            String findingId) {
        if (findingId == null || !findingId.startsWith("fathom:CWE-")) {
            return null;
        }
        String token = "cwe-" + findingId.substring("fathom:CWE-".length())
                .toLowerCase();
        RuleDef best = null;
        int bestScore = -1;
        for (RuleDef d : rules.rules()) {
            if (!d.cwe().contains(token) && !d.tags().contains(token)) continue;
            if (!active.contains(d.id())) continue;
            int score = d.primaryCwe().map(token::equals).orElse(false) ? 10 : 0;
            if (score > bestScore
                    || (score == bestScore && best != null
                        && d.id().uuid().toString()
                            .compareTo(best.id().uuid().toString()) < 0)) {
                best = d;
                bestScore = score;
            }
        }
        return best;
    }

    /** Whether the finding's own id names this rule. */
    private static boolean matchesName(RuleDef d, String findingId) {
        return findingId != null && d.id().name().equalsIgnoreCase(findingId);
    }
}
