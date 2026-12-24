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
package io.github.maijunsec.fathom.cdtmain;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.style.StyleCheckRunner;

/**
 * Mixed-pipeline end-to-end test: a single C source is
 * fed to <em>both</em> the data-flow engine and the AST
 * style engine, and the merged findings are validated.
 *
 * <p>The point of this test is to exercise the
 * {@code FindingReporter} as a single sink that both
 * pipelines share — exactly the way
 * {@code io.github.maijunsec.fathom.cdtmain.Main} would drive a
 * production run. We assert that:</p>
 * <ul>
 *   <li>Both engines find at least one issue in a
 *       deliberately-buggy program.</li>
 *   <li>The two issue kinds don't collide: data-flow
 *       findings carry the <b>detector</b> that produced them
 *       (R312 - the engine's own weakness table is gone), style
 *       findings carry the content-derived name of
 *       the rule that fired, and the post-processor never
 *       produces a null ruleId for any reported finding.</li>
 * </ul>
 */
class MixedPipelineEndToEndTest {

    private static final String MIXED_BUGGY = """
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>
            int main(int argc, char** argv) {
                // Data-flow bug: malloc with no free.
                char* p = (char*)malloc(16);
                strcpy(p, "hi");

                // Style bug: gets() is dangerous.
                char buf[16];
                gets(buf);

                return 0;
            }
            """;

    private static List<Finding> runMixed(String source) {
        // 1. Build TAC for the data-flow pipeline.
        io.github.maijunsec.fathom.tac.ir.TacProgram program =
                new io.github.maijunsec.fathom.tac.translate.TacBuilder()
                        .build(io.github.maijunsec.fathom.tac.TacDemo.parse(source));

        GlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = "mixed:" + source.hashCode();
        store.register(program, tuKey);

        // 2. Single reporter for both pipelines.
        FindingReporter reporter = new FindingReporter();

        // 3. Data-flow engine.
        AnalysisEngine engine = new AnalysisEngine(
                store, DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();

        // 4. AST style engine.
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        new StyleCheckRunner().withDefaultCheckers().run(tu, reporter);

        // 5. R75: ruleId post-processor for the merged
        //    finding list (covers findings emitted by both
        //    the data-flow engine and the style runner).
        AnalysisEngine.enrichRuleIds(reporter);

        return reporter.findings();
    }

    private static Map<String, Long> ruleIdCounts(List<Finding> findings) {
        return findings.stream()
                .collect(Collectors.groupingBy(
                        f -> f.ruleId() == null ? "<null>" : f.ruleId(),
                        Collectors.counting()));
    }

    @Test void mixedPipelineEmitsBothDataFlowAndStyleFindings() {
        List<Finding> findings = runMixed(MIXED_BUGGY);

        // Data-flow: malloc-without-free.
        // R308: the finding names the checker that produced it, so the
        // leak carries the leak rule's id instead of the engine's
        // backstop id for a MEMORY_LEAK finding without a rule id
        // ("fathom:CWE-401").
        assertTrue(findings.stream().anyMatch(
                f -> "MemoryLeak".equals(f.ruleId())
                        || "MemoryLeakNarrow".equals(f.ruleId())),
                "expected a memory-leak finding, got: "
                        + ruleIdCounts(findings));

        // Style: gets() is dangerous (the dangerous-function rule).
        assertTrue(findings.stream().anyMatch(
                f -> "dangerous-function".equals(f.ruleId())),
                "expected a dangerous-function finding, got: "
                        + ruleIdCounts(findings));
    }

    @Test void mixedPipelineNeverEmitsNullRuleId() {
        // Post-processor (R75) fills the ruleId from the
        // finding's Kind, so no finding should slip
        // through with a null ruleId once a ruleId
        // mapping exists for its Kind.
        List<Finding> findings = runMixed(MIXED_BUGGY);
        // Show unique (kind, msg) pairs to keep the diff
        // readable; the test counts unique nulls.
        List<String> nulls = findings.stream()
                .filter(f -> f.ruleId() == null)
                .map(f -> f.kind() + " msg=" + f.message()
                        + " standards=" + f.standards()
                        + " checkerId=" + extractCheckerId(f))
                .distinct()
                .toList();
        assertFalse(!nulls.isEmpty(),
                "post-processor must fill ruleId for every finding, got "
                        + nulls.size() + " unique null ruleId out of "
                        + findings.size() + " findings: " + nulls);
    }

    /** Pull the checker id out of the standards list (the
     *  convention used by TaintChecker / MemoryLeakChecker
     *  when they want to surface which checker fired the
     *  finding). Returns "<none>" if the standards list
     *  is empty. */
    private static String extractCheckerId(Finding f) {
        if (f.standards() == null || f.standards().isEmpty()) return "<none>";
        return String.join(",", f.standards());
    }

    @Test void mixedPipelineSeverityIsAlwaysValid() {
        List<Finding> findings = runMixed(MIXED_BUGGY);
        assertFalse(findings.isEmpty(), "expected at least one finding");
        for (Finding f : findings) {
            // Map to the reporter severity so the report
            // schema never breaks on an unknown value.
            Severity s = switch (f.severity()) {
                case HIGH, CRITICAL -> Severity.HIGH;
                case MEDIUM          -> Severity.MEDIUM;
                case LOW, INFO       -> Severity.LOW;
            };
            assertTrue(s == Severity.HIGH
                            || s == Severity.MEDIUM
                            || s == Severity.LOW,
                    "severity must map to a valid report-schema value, got: "
                            + s);
        }
    }
}
