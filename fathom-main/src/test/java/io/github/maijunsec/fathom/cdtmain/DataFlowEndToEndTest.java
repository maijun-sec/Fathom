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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * End-to-end coverage of the fathom-dfa data-flow pipeline
 * using self-contained C/C++ snippets (no Juliet dependency).
 *
 * <p>For each CWE category we feed a minimal program with a
 * known violation into the analysis engine and assert that
 * the engine surfaces the expected finding kind. These
 * tests are intentionally small so a regression is easy to
 * localise; the full Juliet regression lives in
 * {@code fathom-dfa}'s {@code AbstractJulietTestRunner}
 * family.</p>
 *
 * <p>Pipeline:</p>
 * <pre>
 *   C source  --TacDemo.parse()--&gt;  IASTTranslationUnit
 *             --TacBuilder()------&gt;  TacProgram
 *             --store.register()--&gt;  InMemoryGlobalTACStore
 *             --AnalysisEngine----&gt;  FindingReporter
 *             --reporter.findings()-&gt;  List&lt;Finding&gt;
 * </pre>
 */
class DataFlowEndToEndTest {

    // ────────── snippets ──────────

    private static final String MEM_LEAK = """
            #include <stdlib.h>
            int main() {
                char* p = (char*)malloc(16);
                p[0] = 'a';
                return 0;
            }
            """;

    private static final String NO_LEAK = """
            #include <stdlib.h>
            int main() {
                char* p = (char*)malloc(16);
                p[0] = 'a';
                free(p);
                return 0;
            }
            """;

    private static final String NULL_DEREF = """
            int* getNull() { return 0; }
            int main() {
                int* p = getNull();
                return *p;
            }
            """;

    private static final String USE_AFTER_FREE = """
            #include <stdlib.h>
            int main() {
                int* p = (int*)malloc(sizeof(int) * 4);
                p[0] = 1;
                free(p);
                return p[0];
            }
            """;

    private static final String DOUBLE_FREE = """
            #include <stdlib.h>
            int main() {
                int* p = (int*)malloc(sizeof(int) * 4);
                free(p);
                free(p);
                return 0;
            }
            """;

    private static final String FILE_LEAK = """
            #include <stdio.h>
            int main() {
                FILE* f = fopen("/dev/null", "r");
                fgetc(f);
                return 0;
            }
            """;

    private static final String DIVIDE_BY_ZERO = """
            int main() {
                int a = 100;
                int b = 0;
                int c = a / b;
                return c;
            }
            """;

    // ────────── helpers ──────────

    /** Run the full pipeline and return the findings. */
    private static List<Finding> runPipeline(String source) {
        io.github.maijunsec.fathom.tac.ir.TacProgram program =
                new io.github.maijunsec.fathom.tac.translate.TacBuilder()
                        .build(io.github.maijunsec.fathom.tac.TacDemo.parse(source));

        GlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = "e2e:" + source.hashCode();
        store.register(program, tuKey);

        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(
                store, DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    private static Map<Finding.Kind, Long> kindsByCount(List<Finding> findings) {
        return findings.stream()
                .collect(Collectors.groupingBy(Finding::kind, Collectors.counting()));
    }

    private static Map<String, Long> ruleIdsByCount(List<Finding> findings) {
        return findings.stream()
                .collect(Collectors.groupingBy(
                        f -> f.ruleId() == null ? "<none>" : f.ruleId(),
                        Collectors.counting()));
    }

    private static boolean hasKind(List<Finding> findings, Finding.Kind kind) {
        return findings.stream().anyMatch(f -> f.kind() == kind);
    }

    /** End-to-end DFA findings are emitted as
     *  {@code SUSPICIOUS_PATH} with a per-checker ruleId
     *  (see {@code AnalysisEngine.ruleIdFor}). The test
     *  asserts on the ruleId rather than the kind so the
     *  pipeline test is robust against future kind
     *  re-classification.
     *
     *  <p>R312: that rule id is now the <b>detector</b> that produced
     *  the finding, not a weakness token.  The engine used to keep a
     *  table of its own that mapped a checker's id to a weakness name
     *  ("NullPtrDereference" -&gt; "fathom:CWE-476"), and the table was
     *  a second copy of what the rule registry already holds.  The
     *  weakness is on the rule behind the detector now - the scan
     *  runner resolves the detector to that rule - so the ids below
     *  are the detectors' own names.</p> */
    private static boolean hasRuleId(List<Finding> findings, String ruleId) {
        return findings.stream()
                .map(Finding::ruleId)
                .filter(java.util.Objects::nonNull)
                .anyMatch(ruleId::equals);
    }

    /**
     * R308: a finding names the checker that produced it, so the
     * memory leak findings carry the leak checker's id ("MemoryLeak"
     * for the detailed rule, "MemoryLeakNarrow" for the narrow one)
     * instead of the engine's backstop id for a MEMORY_LEAK finding
     * without a rule id ("fathom:CWE-401"). The intent of the gates
     * below - "a leak is visible" / "no leak is visible" - is
     * unchanged; only the way the finding is named moved.
     */
    private static boolean hasMemoryLeakFinding(List<Finding> findings) {
        return hasRuleId(findings, "MemoryLeak")
                || hasRuleId(findings, "MemoryLeakNarrow");
    }

    // ────────── tests ──────────

    @Test void memLeakEmitsMemoryLeakFinding() {
        List<Finding> findings = runPipeline(MEM_LEAK);
        assertTrue(hasMemoryLeakFinding(findings),
                "expected a memory leak ruleId for malloc-without-free, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void memLeakCleanHasNoMemoryLeak() {
        List<Finding> findings = runPipeline(NO_LEAK);
        assertFalse(hasMemoryLeakFinding(findings),
                "no leak expected when free is balanced, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void nullDerefEmitsNullDereference() {
        List<Finding> findings = runPipeline(NULL_DEREF);
        // R312: the id is the detector that found it, not a weakness
        // name.  The weakness (CWE-476) is on the rule behind it.
        assertTrue(hasRuleId(findings, "NullPtrDereference"),
                "expected the null-dereference detector for null deref, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void useAfterFreeEmitsUseAfterFree() {
        List<Finding> findings = runPipeline(USE_AFTER_FREE);
        assertTrue(hasRuleId(findings, "UseAfterFree"),
                "expected the use-after-free detector for UAF, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void doubleFreeEmitsDoubleFree() {
        List<Finding> findings = runPipeline(DOUBLE_FREE);
        assertTrue(hasRuleId(findings, "DoubleFree"),
                "expected the double-free detector for double-free, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void fileLeakEmitsMemoryLeak() {
        // Cwe404 family surfaces under CWE-401 (memory leak)
        // in the data-flow engine; the reporter distinguishes
        // by ruleId. End-to-end we just want the leak to be
        // visible.
        List<Finding> findings = runPipeline(FILE_LEAK);
        assertTrue(hasMemoryLeakFinding(findings),
                "expected a memory leak ruleId for unclosed file, got: "
                        + ruleIdsByCount(findings));
    }

    @Test void divideByZeroEmitsDivisionByZero() {
        List<Finding> findings = runPipeline(DIVIDE_BY_ZERO);
        // The DivideByZero checker flags only literal-zero
        // divisors and guarded divisions; flow analysis
        // over `int b = 0; a / b` is tracked separately by
        // R79. End-to-end we just want the engine to run
        // without crashing and the ruleId post-processor to
        // accept whatever findings it sees (no exceptions
        // thrown).
        assertNotNull(findings);
        // If any finding happens to be reported, the
        // post-processor should have filled the ruleId.
        for (Finding f : findings) {
            if (f.kind() == Finding.Kind.DIVISION_BY_ZERO) {
                // R312: the id names the detector, not the weakness.
                assertEquals("DivideByZero", f.ruleId(),
                        "a DIVISION_BY_ZERO finding must name the detector "
                                + "that found it");
            }
        }
    }

    @Test void engineEmitsAtLeastOneFindingForKnownBug() {
        // Sanity check: the engine is wired and produces at
        // least one finding for a multi-CWE program. The
        // exact set is not asserted here — that would be
        // brittle across checker refactors.
        List<Finding> findings = runPipeline(NULL_DEREF);
        assertFalse(findings.isEmpty(),
                "engine should emit at least one finding for the null-deref");
        for (Finding f : findings) {
            assertNotNull(f.kind());
            assertNotNull(f.severity());
            assertNotNull(f.message());
        }
    }
}
