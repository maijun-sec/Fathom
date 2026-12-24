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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.platform.DangerousFunctionChecker;

/**
 * R270: a C++ stream extraction into a buffer has to be recognised as
 * an unbounded read when the stream carries no width limit.
 *
 * <p>The extraction {@code cin >> buffer} is an overloaded
 * {@code operator>>}, and the TAC lowers it as a right shift - there is
 * no separate shape for it:</p>
 *
 * <pre>{@code
 *   binop_0 = cin_0 >> charBuffer_0
 * }</pre>
 *
 * <p>The detection used to look for a CALL to {@code operator>>}, so it
 * never matched and the Juliet CWE-676 family measured zero true
 * positives even though the corpus is nothing but unbounded
 * extractions.</p>
 *
 * <p>A width-limited extraction first calls the stream's {@code width}
 * setter, which the TAC lowers as a member call:</p>
 *
 * <pre>{@code
 *   call_0  = "width"(10) [this=cin_0]
 *   binop_0 = cin_0 >> charBuffer_0
 * }</pre>
 *
 * <p>So the presence of a width setter is what separates the bounded
 * form from the unbounded one - and it has to PRECEDE the extraction: a
 * setter bounds the extraction that follows it, not the ones before it.</p>
 *
 * <p>The source below is the Juliet CWE-676 shape, parsed through the
 * same header stub the corpus runner uses, so the TAC shape is the one
 * the measurement sees.</p>
 */
class R270StreamExtractionTest {

    private static final String MESSAGE_PREFIX =
            "Unbounded stream extraction";

    /** The Juliet CWE-676 basic_01 shape: the bad side and the good side. */
    private static final String SOURCE = """
            using namespace std;

            void bad() {
                char charBuffer[10];
                cin >> charBuffer;
                charBuffer[9] = '\\0';
                printLine(charBuffer);
            }

            static void good1() {
                char charBuffer[10];
                cin.width(10);
                cin >> charBuffer;
                charBuffer[9] = '\\0';
                printLine(charBuffer);
            }
            """;

    /**
     * The unbounded extraction comes FIRST and the bounded one second,
     * so a width setter anywhere in the function must not be enough to
     * silence the first extraction.
     */
    private static final String MIXED_SOURCE = """
            using namespace std;

            static void mixed() {
                char first[10];
                char second[10];
                cin >> first;
                cin.width(10);
                cin >> second;
            }
            """;

    private static List<Finding> runDangerousFunctionChecker(String source) {
        String src = JulietSupport.withHeader(source, "test.cpp");
        TacBuilder.setPreserveMemberCallNameForTU(null);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.cpp");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(DangerousFunctionChecker.class),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    private static List<Finding> extractionFindings(List<Finding> findings) {
        List<Finding> out = new ArrayList<>();
        for (Finding f : findings) {
            String msg = f.message() == null ? "" : f.message();
            if (msg.startsWith(MESSAGE_PREFIX)) out.add(f);
        }
        return out;
    }

    // ────────────── behaviour ──────────────

    @Test
    void anUnboundedStreamExtractionIsReported() {
        List<Finding> findings = extractionFindings(
                runDangerousFunctionChecker(SOURCE));
        assertEquals(1, findings.size(),
                "expected exactly one unbounded extraction, got: " + findings);
        Finding f = findings.get(0);
        assertEquals("bad", f.function().name(),
                "expected the finding on the bad side, got: " + f.function().name());
        assertEquals("fathom:CWE-676", f.ruleId(),
                "expected the finding to carry the CWE-676 rule id, got: "
                        + f.ruleId());
    }

    @Test
    void aWidthLimitedStreamExtractionIsNotReported() {
        List<Finding> findings = extractionFindings(
                runDangerousFunctionChecker(SOURCE));
        for (Finding f : findings) {
            assertTrue(!"good1".equals(f.function().name()),
                    "the width-limited extraction must not be reported, got: "
                            + f.function().name());
        }
    }

    /**
     * The width setter bounds the extraction that FOLLOWS it. The
     * Juliet CWE-676 "12" variant puts the unbounded extraction first
     * and the bounded one second in the same function, so a setter
     * anywhere in the function would silence the flaw.
     */
    @Test
    void aWidthSetterOnlyBoundsTheExtractionsThatFollowIt() {
        List<Finding> findings = extractionFindings(
                runDangerousFunctionChecker(MIXED_SOURCE));
        assertEquals(1, findings.size(),
                "expected only the first extraction to be reported, got: "
                        + findings);
    }
}
