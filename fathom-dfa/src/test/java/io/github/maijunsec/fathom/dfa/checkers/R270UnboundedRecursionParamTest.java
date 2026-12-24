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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker;

/**
 * R270: a recursive function's base case has to be recognised when the
 * parameter's name carries an underscore.
 *
 * <p>{@code UnboundedRecursionChecker} recognises the canonical
 * {@code if (level == 0) return;} base case by comparing the branch
 * condition against the function's parameter table. Before R270 the two
 * sides did not agree on the name:</p>
 *
 * <ul>
 *   <li>the parameter table stored the name as it comes out of the
 *       TAC ({@code max_level});</li>
 *   <li>the use site was matched by cutting the name at its FIRST
 *       underscore ({@code max}), so the lookup never matched.</li>
 * </ul>
 *
 * <p>A function whose parameter name happens to contain an underscore
 * therefore lost its base case, and the checker reported a bounded
 * recursion as unbounded.</p>
 *
 * <p>R270 compares base names on both sides: the parameter table stores
 * the base name, and the use site is reduced with the same rule (strip
 * a trailing {@code _<digits>} SSA suffix).</p>
 *
 * <p>Note that the TAC parameter carries the SSA version separately
 * ({@code TacVar.name()} is {@code max_level}, {@code version()} is 0);
 * the {@code _0} only shows up in the rendered form. So the defect is
 * the underscore in the source name, not the SSA suffix.</p>
 */
class R270UnboundedRecursionParamTest {

    private static final String DECLS = "";

    /**
     * A recursive pair: {@code helperBad} has no base case,
     * {@code helperGood} stops at the parameter's lower bound.
     *
     * @param paramName the parameter's name in the source
     */
    private static String recursiveSource(String paramName) {
        return """
                void bad() {
                    helperBad(1);
                }

                void good() {
                    helperGood(1);
                }

                static void helperBad(unsigned %s) {
                    helperBad(%s + 1);
                }

                static void helperGood(unsigned %s) {
                    if (%s == 0) {
                        return;
                    }
                    helperGood(%s - 1);
                }
                """.formatted(paramName, paramName, paramName, paramName, paramName);
    }

    private static List<Finding> runRecursionChecker(String body) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(DECLS + body));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(UnboundedRecursionChecker.class),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    private static List<String> findingsIn(List<Finding> findings, String fnName) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.function() == null) continue;
            if (!fnName.equals(f.function().name())) continue;
            out.add(f.message() == null ? "" : f.message());
        }
        return out;
    }

    // ────────────── the defect ──────────────

    /**
     * The parameter's name contains an underscore, so the base case
     * must still be found and the bounded recursion must stay quiet.
     */
    @Test
    void anUnderscoredParameterKeepsItsBaseCase() {
        List<Finding> findings = runRecursionChecker(recursiveSource("max_level"));
        List<String> good = findingsIn(findings, "helperGood");
        assertTrue(good.isEmpty(),
                "expected the bounded recursion to stay quiet, got: " + good);
    }

    // ────────────── the control ──────────────

    /**
     * The same shape without an underscore in the parameter's name has
     * to behave the same way: quiet on the bounded side.
     */
    @Test
    void aPlainParameterKeepsItsBaseCase() {
        List<Finding> findings = runRecursionChecker(recursiveSource("level"));
        List<String> good = findingsIn(findings, "helperGood");
        assertTrue(good.isEmpty(),
                "expected the bounded recursion to stay quiet, got: " + good);
    }

    /**
     * Negative control: the recursion without a base case still has to
     * be reported. A fix that only silenced the comparison would lose
     * the true positive.
     */
    @Test
    void aRecursionWithoutABaseCaseIsStillReported() {
        List<Finding> findings = runRecursionChecker(recursiveSource("max_level"));
        List<String> bad = findingsIn(findings, "helperBad");
        assertTrue(!bad.isEmpty(),
                "expected the unbounded recursion to be reported");
    }
}
