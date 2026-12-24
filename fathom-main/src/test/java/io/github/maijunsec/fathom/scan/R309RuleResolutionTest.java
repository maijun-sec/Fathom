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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.rule.RuleDef;
import io.github.maijunsec.fathom.dfa.rule.RuleId;
import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.Test;

/**
 * R309: the rule reader, on its own.
 *
 * <p>The rule that owns a finding is decided from the detector that
 * produced it. This gate pins the decisions that reader makes, with
 * rules and detectors that are small enough to read.</p>
 *
 * <p>This gate uses the reader, which is new in this round, so it
 * lives in a file of its own - the behaviour gate beside it still
 * compiles against the old engine, where it fails.</p>
 */
class R309RuleResolutionTest {

    /** A rule over the stub detector. */
    private static final RuleDef DETAILED = RuleDef.builder()
            .id(new RuleId(java.util.UUID.fromString(
                    "11111111-1111-4111-8111-111111111111"), "DETAILED"))
            .javaClass(StubChecker.class.getName())
            .description("the detailed rule")
            .cwe("cwe-476")
            .build();

    /** A second rule over the same detector, claiming it. */
    private static final RuleDef CLAIMING = RuleDef.builder()
            .id(new RuleId(java.util.UUID.fromString(
                    "22222222-2222-4222-8222-222222222222"), "CLAIMING"))
            .javaClass(StubChecker.class.getName())
            .description("the rule that claims the detector")
            .cwe("cwe-476")
            .checkerIdOverride(StubChecker.ID)
            .build();

    /** A rule about the same weakness, over another detector. */
    private static final RuleDef SIBLING = RuleDef.builder()
            .id(new RuleId(java.util.UUID.fromString(
                    "33333333-3333-4333-8333-333333333333"), "SIBLING"))
            .javaClass(OtherChecker.class.getName())
            .description("the sibling rule")
            .cwe("cwe-476")
            .primaryCwe("cwe-476")
            .build();

    /** The rule set without the claiming rule. */
    private static RuleRegistry plainRules() {
        return RuleRegistry.builder().add(DETAILED).add(SIBLING).build();
    }

    /** The rule set with the claiming rule. */
    private static RuleRegistry claimingRules() {
        return RuleRegistry.builder()
                .add(DETAILED).add(CLAIMING).add(SIBLING).build();
    }

    private static CheckerRegistry detectors() {
        return CheckerRegistry.builder()
                .addClass(StubChecker.class)
                .addClass(OtherChecker.class)
                .build();
    }

    @Test
    void theRuleOverTheProducersClassOwnsTheFinding() {
        Finding f = finding("fathom:CWE-476", StubChecker.ID);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertSame(DETAILED, def,
                "a finding that names the weakness must still land on the "
                        + "rule that owns the detector that found it, not "
                        + "on the sibling that covers the same weakness");
    }

    @Test
    void aRuleThatClaimsTheDetectorWins() {
        Finding f = finding("fathom:CWE-476", StubChecker.ID);
        RuleDef def = RuleAttribution.resolve(claimingRules(), detectors(),
                Set.of(DETAILED.id(), CLAIMING.id(), SIBLING.id()), f);
        assertSame(CLAIMING, def,
                "the rule that claims the detector owns its findings");
    }

    @Test
    void aClaimingRuleThatDidNotRunDoesNotStealTheFinding() {
        Finding f = finding("fathom:CWE-476", StubChecker.ID);
        RuleDef def = RuleAttribution.resolve(claimingRules(), detectors(),
                Set.of(DETAILED.id()), f);
        assertSame(DETAILED, def,
                "a rule that did not run cannot own a finding - not even "
                        + "by claiming the detector");
    }

    @Test
    void aFindingWithoutADetectorFallsBackToTheWeakness() {
        Finding f = finding("fathom:CWE-476", null);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertSame(SIBLING, def,
                "a finding no detector produced is filed under the rule "
                        + "that is about its weakness");
    }

    @Test
    void aFindingThatNamesARuleUuidIsFiledUnderIt() {
        Finding f = finding(SIBLING.id().uuid().toString(), StubChecker.ID);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertSame(SIBLING, def,
                "a finding that names a rule's UUID is filed under it");
    }

    @Test
    void aFindingThatNamesARuleByNameIsFiledUnderIt() {
        Finding f = finding(SIBLING.id().name(), null);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertSame(SIBLING, def,
                "a finding that names a rule by name is filed under it");
    }

    @Test
    void anUnknownWeaknessDoesNotDecideTheRule() {
        Finding f = finding("fathom:CWE-999", StubChecker.ID);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertSame(DETAILED, def,
                "the detector that found the finding decides the rule, not "
                        + "the weakness name the finding carries");
    }

    @Test
    void aFindingThatNoRuleCoversIsOwnedByNoRule() {
        Finding f = finding("fathom:CWE-999", null);
        RuleDef def = RuleAttribution.resolve(plainRules(), detectors(),
                Set.of(DETAILED.id(), SIBLING.id()), f);
        assertNull(def,
                "no rule covers this finding, and the reader must not "
                        + "invent one");
    }

    @Test
    void theDetectorIsFoundByItsOwnId() {
        assertEquals("StubDetector", StubChecker.ID);
    }

    // ─────────────────── helpers ───────────────────

    /** A finding with a rule id and a producer. */
    private static Finding finding(String ruleId, String producerId) {
        return new Finding(Finding.Kind.NULL_DEREFERENCE,
                Finding.Severity.HIGH, "a finding", null, null, null, null,
                ruleId, List.of(), List.of(), producerId);
    }

    /** A detector that names itself. */
    public static final class StubChecker implements Checker {
        static final String ID = "StubDetector";

        @Override public String id() { return ID; }
        @Override public String description() { return "stub"; }
        @Override public Finding.Severity defaultSeverity() {
            return Finding.Severity.MEDIUM;
        }
        @Override public Set<FactKind> declaredKinds() { return Set.of(); }
    }

    /** A second detector, over another weakness rule. */
    public static final class OtherChecker implements Checker {
        @Override public String id() { return "OtherDetector"; }
        @Override public String description() { return "other stub"; }
        @Override public Finding.Severity defaultSeverity() {
            return Finding.Severity.MEDIUM;
        }
        @Override public Set<FactKind> declaredKinds() { return Set.of(); }
    }
}
