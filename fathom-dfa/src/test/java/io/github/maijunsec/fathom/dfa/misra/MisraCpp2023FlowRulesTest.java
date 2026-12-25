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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.rules.MisraCpp2023Standards;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * The MISRA C++:2023 data-flow rules, which are built from the
 * configuration rather than from Java constants.
 *
 * <p>The tests pin three things: that the configuration says what the
 * rule set used to say in Java, that the profile replaces the built-in
 * rules instead of running beside them, and that the profile reports
 * the same defects under the MISRA sections.</p>
 */
class MisraCpp2023FlowRulesTest {

    private static MisraCpp2023FlowRules rules;
    private static MisraFlowRuleConfig config;

    @BeforeAll
    static void load() {
        rules = new MisraCpp2023FlowRules();
        config = rules.config();
    }

    // ─────────────────── the configuration ───────────────────

    @Test
    void theFourRulesAreBuilt() {
        assertEquals(4, rules.size(),
                "expected 4 data-flow rules, got " + rules.size());
        assertEquals(4, rules.checkers().size(),
                "checkers should match rule count");
    }

    @Test
    void theRuleIdsAreTheMisraSections() {
        Set<String> expected = new HashSet<>(Set.of(
                "MisraCpp_0_3_2",
                "MisraCpp_4_1_3",
                "MisraCpp_6_8_1",
                "MisraCpp_11_6_2"));
        assertEquals(expected, new HashSet<>(rules.ruleIds()),
                "the set of flow-rule ids changed");
    }

    @Test
    void theMappingAndTheDefinitionsCoverTheSameRules() {
        Set<String> defined = new HashSet<>();
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            defined.add(d.key);
        }
        assertEquals(defined, new HashSet<>(config.mapper().semanticIds()),
                "a rule is defined but not mapped, or mapped but not defined");
    }

    @Test
    void everySectionIsKnownToTheStandardsRegistry() {
        for (String misraId : rules.ruleIds()) {
            assertFalse(MisraCpp2023Standards.standardsFor(misraId).isEmpty(),
                    "no standard for " + misraId);
            assertTrue(MisraCpp2023Standards.standardsFor(misraId).stream()
                            .anyMatch(r -> "cwe".equals(r.id())),
                    "no CWE for " + misraId);
        }
    }

    @Test
    void everySectionResolvesBackToItsRule() {
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            String misraId = config.misraIdFor(d.key);
            assertNotNull(misraId, "no section for " + d.key);
            assertEquals(List.of(d.key), config.mapper().semanticIdsFor(misraId),
                    "the reverse lookup does not find " + d.key);
        }
    }

    @Test
    void everyConfiguredFamilyResolves() {
        for (MisraFlowRuleConfig.Definition d : config.definitions()) {
            for (String family : List.of(
                    String.valueOf(d.sourcesFamily),
                    String.valueOf(d.sinksFamily),
                    String.valueOf(d.sanitizersFamily))) {
                if (family.equals("null")) continue;
                assertFalse(MisraFlowRuleConfig.familyMembers(family).isEmpty(),
                        "family " + family + " of " + d.key + " is empty");
            }
        }
    }

    @Test
    void everyRuleHasADescriptionAndASeverity() {
        for (Checker c : rules.checkers()) {
            assertNotNull(c.id(), "no id");
            assertNotNull(c.description(), "no description: " + c.id());
            assertTrue(c.description().contains("MISRA"),
                    "description missing 'MISRA': " + c.description());
            assertNotNull(c.defaultSeverity(), "no severity: " + c.id());
        }
    }

    @Test
    void theDescriptionsAndSeveritiesAreTheOnesTheRuleSetUsedToCarry() {
        assertEquals("MISRA Directive 0.3.2: A function call must not violate preconditions",
                descriptionOf("MisraCpp_0_3_2"));
        assertEquals("MISRA Rule 4.1.3: No undefined or severely unspecified behaviour",
                descriptionOf("MisraCpp_4_1_3"));
        assertEquals("MISRA Rule 6.8.1: An object must not be accessed outside its lifetime",
                descriptionOf("MisraCpp_6_8_1"));
        assertEquals("MISRA Rule 11.6.2: The value of an object must be written before being read",
                descriptionOf("MisraCpp_11_6_2"));
        assertEquals(Finding.Severity.HIGH, severityOf("MisraCpp_0_3_2"));
        assertEquals(Finding.Severity.HIGH, severityOf("MisraCpp_4_1_3"));
        assertEquals(Finding.Severity.HIGH, severityOf("MisraCpp_6_8_1"));
        assertEquals(Finding.Severity.MEDIUM, severityOf("MisraCpp_11_6_2"));
    }

    @Test
    void thePreconditionRuleKeepsItsFunctionNames() {
        // The names the rule set used to carry as Java constants.
        Set<String> sources = SinkFamilyRegistry.defaults()
                .family("rule:MisraCpp_0_3_2:sources");
        assertEquals(Set.of("read", "recv", "recvfrom", "fread", "fgets",
                        "gets", "scanf", "fscanf", "sscanf", "getenv", "rand"),
                sources);
        Set<String> sinks = SinkFamilyRegistry.defaults()
                .family("rule:MisraCpp_0_3_2:sinks");
        assertEquals(Set.of("memcpy", "memmove", "strcpy", "strcat", "strlen",
                        "strncat", "strncpy"),
                sinks);
    }

    @Test
    void theUndefinedBehaviourRuleUsesTheEngineTaintFamilies() {
        // The built-in taint rule's own families, so the profile reports
        // exactly what the built-in rule reports.
        Set<String> sources = SinkFamilyRegistry.defaults()
                .family("rule:MisraCpp_4_1_3:sources");
        assertEquals(SinkFamilyRegistry.defaults().family("taint.sources"),
                sources);
        Set<String> sinks = SinkFamilyRegistry.defaults()
                .family("rule:MisraCpp_4_1_3:sinks");
        assertEquals(SinkFamilyRegistry.defaults().family("taint.sinks"), sinks);
    }

    // ─────────────────── the profile ───────────────────

    @Test
    void theProfileReplacesTheBuiltInRules() {
        CheckerRegistry base = DefaultCheckerRegistry.all();
        CheckerRegistry profile = rules.profile(base);
        assertNull(profile.byId("Taint"),
                "the built-in taint rule must not run beside its MISRA version");
        assertNull(profile.byId("UseAfterFree"),
                "the built-in use-after-free rule must not run beside its MISRA version");
        assertNull(profile.byId("UninitRead"),
                "the built-in uninitialised-read rule must not run beside its MISRA version");
        assertNotNull(profile.byId("MisraCpp_4_1_3"));
        assertNotNull(profile.byId("MisraCpp_6_8_1"));
        assertNotNull(profile.byId("MisraCpp_11_6_2"));
        assertNotNull(profile.byId("MisraCpp_0_3_2"));
        // Three rules replaced, one added.
        assertEquals(base.size() + 1, profile.size(),
                "the profile should hold the base rules, three of them "
                        + "replaced, plus the precondition rule");
    }

    @Test
    void theProfileKeepsTheOtherBuiltInRules() {
        CheckerRegistry base = DefaultCheckerRegistry.all();
        CheckerRegistry profile = rules.profile(base);
        assertNotNull(profile.byId("OutOfBounds"));
        assertNotNull(profile.byId("DoubleFree"));
        assertNotNull(profile.byId("IntegerOverflow"));
    }

    // ─────────────────── the detector behind the rule ───────────────────

    /**
     * A rule that stands for a built-in rule is a different rule with
     * a different id, and the same detector.  The analyses that
     * dispatch on the detector - the reverse-validate refinement - ask
     * the detector, not the rule.
     */
    @Test
    void aStandingRuleIsTheDetectorOfTheRuleItStandsFor() {
        assertEquals("UseAfterFree",
                new UseAfterFreeChecker().detectorId());
        assertEquals("UseAfterFree",
                rules.profile(DefaultCheckerRegistry.all())
                        .byId("MisraCpp_6_8_1").detectorId(),
                "the MISRA lifetime rule is the use-after-free detector");

        assertEquals("Taint", new TaintChecker().detectorId());
        assertEquals("Taint", new TaintedScalarChecker().detectorId(),
                "the scalar variant shares the taint detector");
        assertEquals("Taint",
                rules.profile(DefaultCheckerRegistry.all())
                        .byId("MisraCpp_4_1_3").detectorId(),
                "the MISRA undefined-behaviour rule is the taint detector");
    }

    /**
     * A checker that is its own detector keeps its own id - the seam
     * changes nothing for the built-in rules.
     */
    @Test
    void aCheckerThatIsItsOwnDetectorKeepsItsId() {
        NullPointerDereferenceNarrowChecker own =
                new NullPointerDereferenceNarrowChecker();
        assertEquals(own.id(), own.detectorId());
    }

    // ─────────────────── behaviour ───────────────────

    @Test
    void theProfileReportsTheSameDefectsUnderTheMisraSections() {
        String source = ""
                + "#include <stdlib.h>\n"
                + "#include <unistd.h>\n"
                + "extern char *getenv(char *name);\n"
                + "extern int system(char *command);\n"
                + "void uaf_case(void) {\n"
                + "    char *p = (char *)malloc(10);\n"
                + "    free(p);\n"
                + "    char c = *p;\n"
                + "}\n"
                + "void taint_case(void) {\n"
                + "    char buf[64];\n"
                + "    read(0, buf, 64);\n"
                + "    system(buf);\n"
                + "}\n"
                + "void uninit_case(void) {\n"
                + "    char *e = getenv(\"PATH\");\n"
                + "    system(e);\n"
                + "}\n"
                // R448: the value of a local and the storage behind a
                // pointer are two things, and a call's RESULT is a value:
                // `uninit_case` above is not a read-before-write defect
                // (the value comes from getenv), so the rule needs a
                // defect that really reads an object that was never
                // written.  Before R448 the rule fired on the getenv
                // case, which was a false positive.
                + "void uninit_write_case(void) {\n"
                + "    char *e;\n"
                + "    system(e);\n"
                + "}\n";
        List<Finding> built = run(DefaultCheckerRegistry.all(), source);
        List<Finding> profiled = run(rules.profile(DefaultCheckerRegistry.all()),
                source);
        assertFalse(built.isEmpty(), "the snippet should produce findings");
        assertEquals(defects(built), defects(profiled),
                "the profile must report the same defects as the default scan");
        Set<String> ruleIds = new HashSet<>();
        for (Finding f : profiled) {
            if (f.ruleId() != null) ruleIds.add(f.ruleId());
        }
        assertTrue(ruleIds.contains("MisraCpp_6_8_1"),
                "no MISRA lifetime finding in " + ruleIds);
        assertTrue(ruleIds.contains("MisraCpp_4_1_3"),
                "no MISRA undefined-behaviour finding in " + ruleIds);
        assertTrue(ruleIds.contains("MisraCpp_11_6_2"),
                "no MISRA read-before-write finding in " + ruleIds);
    }

    @Test
    void theReadBeforeWriteRuleCarriesItsMisraId() {
        // The rule states the id its findings carry; the engine's own
        // checker-id table knows the built-in rule but not this one.
        Checker checker = rules.profile(DefaultCheckerRegistry.all())
                .byId("MisraCpp_11_6_2");
        assertNotNull(checker, "the read-before-write rule is missing");
        assertEquals("MisraCpp_11_6_2", checker.findingRuleId());
        assertEquals("MisraCpp_11_6_2", checker.id());
    }

    @Test
    void thePreconditionRuleFindsWhatTheBuiltInTaintRuleMisses() {
        // strlen is a member of the precondition rule's sink family and
        // not of the engine's taint.sinks family, so the built-in taint
        // rule stays silent - and the precondition rule does not.
        String source = ""
                + "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "void precondition_case(void) {\n"
                + "    char buf[64];\n"
                + "    read(0, buf, 64);\n"
                + "    unsigned long n = strlen(buf);\n"
                + "}\n";
        List<Finding> built = run(DefaultCheckerRegistry.all(), source);
        assertTrue(taintFindings(built).isEmpty(),
                "the built-in taint rule is expected to stay silent, got "
                        + taintFindings(built));
        List<Finding> profiled = run(rules.profile(DefaultCheckerRegistry.all()),
                source);
        boolean found = false;
        for (Finding f : profiled) {
            if ("MisraCpp_0_3_2".equals(f.ruleId())) found = true;
        }
        assertTrue(found, "the precondition rule did not fire");
    }

    // ─────────────────── helpers ───────────────────

    private String descriptionOf(String ruleId) {
        for (Checker c : rules.checkers()) {
            if (ruleId.equals(c.id())) return c.description();
        }
        return null;
    }

    private Finding.Severity severityOf(String ruleId) {
        for (Checker c : rules.checkers()) {
            if (ruleId.equals(c.id())) return c.defaultSeverity();
        }
        return null;
    }

    /** The defects a run found, without the rule ids: the profile
     *  renames the rules, it does not change the defects. */
    private static List<String> defects(List<Finding> findings) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            String where = f.function() == null ? "?" : f.function().name();
            out.add(f.kind() + "|" + where + "|" + f.message());
        }
        java.util.Collections.sort(out);
        return out;
    }

    /** The taint findings of a run. */
    private static List<Finding> taintFindings(List<Finding> findings) {
        List<Finding> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.kind() == Finding.Kind.TAINT_FLOW) out.add(f);
        }
        return out;
    }

    private static List<Finding> run(CheckerRegistry registry, String source) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        store.register(prog, "case.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, registry, reporter,
                new SymbolicInterpreter(), AnalysisConfig.DEFAULT, null);
        engine.run();
        return reporter.findings();
    }
}
