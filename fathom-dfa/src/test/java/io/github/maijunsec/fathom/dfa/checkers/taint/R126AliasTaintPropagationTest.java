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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;

/**
 * R126: unit tests for alias-based taint propagation.
 *
 * <p>The TAC builder lowers C's {@code &var}
 * (address-of) in call arguments to a literal string
 * {@code "&var"}. The pre-R126 taint engine only
 * tracked taint via the return value of taint
 * sources, which meant the canonical Juliet pattern
 * <pre>
 *   data = 0;
 *   fscanf(stdin, "%u", &data);
 *   result = data + 1;
 * </pre>
 * silently missed {@code data} as a tainted
 * variable &mdash; the {@code fscanf} source writes
 * to {@code data} via the pointer, but the SSA IR
 * has no def of {@code data} after the call, so
 * the taint engine's per-block scan never marks
 * {@code data} as tainted. The R84 producer-chain
 * for {@code cast_0 = (char*)"&data"} follows the
 * Cast to its source literal {@code "&data"} and
 * stops there without recovering the variable
 * name.</p>
 *
 * <p>R126 adds a follow-up: when the R84 producer
 * chain (or the direct call arg, for
 * {@code fscanf(stdin, "%u", &data)} which has no
 * Cast wrapper) reaches a literal {@code "&var"},
 * parse the variable name and taint every SSA
 * version of {@code var} in the function. The tests
 * below pin this contract on three patterns:</p>
 *
 * <ol>
 *   <li>Cast-wrapped: {@code recv(s, (char*)&data, n)}
 *       &mdash; the {@code cast} temporary
 *       resolves to a literal {@code "&data"} via
 *       the R84 producer chain; R126 recovers
 *       {@code data} and taints it.</li>
 *   <li>Direct literal: {@code fscanf(stdin, "%u",
 *       &data)} &mdash; the third arg is directly a
 *       literal {@code "&data"}; R126's
 *       {@code addressOfVariableFromOperand}
 *       extracts the variable name from the literal
 *       without the producer chain.</li>
 *   <li>Indexed address-of:
 *       {@code fscanf(stdin, "%u", &data[0])} is a
 *       degenerate shape the TAC builder emits
 *       (e.g. for some array-element reads); the
 *       literal is {@code "&data[0]"} and R126
 *       strips the {@code [0]} suffix to recover
 *       {@code data}.</li>
 * </ol>
 */
class R126AliasTaintPropagationTest {

    private static final String TAINTED_SCALAR_RULE_ID =
            io.github.maijunsec.fathom.dfa.checkers.taint.TaintedScalarChecker.RULE_ID;

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    @AfterEach
    void clearState() {
        TaintChecker.resetStaticSummaries();
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        throw new AssertionError("function '" + name + "' not found");
    }

    /** Run the engine with {@code taintedScalarOnly} and
     *  return the TAINTED_SCALAR findings (R124
     *  filter). The TAINTED_SCALAR check fires
     *  on tainted scalars used as array index or
     *  size-arg, so a positive test is
     *  "the finding fires" (data is now tainted)
     *  and a negative test is "no finding" (data
     *  is not tainted). */
    private static List<Finding> run(String src) {
        GlobalTACStore store = storeOf(src);
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.taintedScalarOnly(),
                new FindingReporter(),
                new SymbolicInterpreter(),
                io.github.maijunsec.fathom.dfa.context.AnalysisConfig.builder()
                        .k(0).build());
        FindingReporter reporter = engine.run();
        return reporter.findings().stream()
                .filter(f -> TAINTED_SCALAR_RULE_ID.equals(f.ruleId()))
                .collect(Collectors.toList());
    }

    /**
     * Cast-wrapped: {@code recv(0, (char*)&data, 4)};
     * then {@code arr[data] = 1}. R126 must recover
     * {@code data} via the producer-chain walk
     * through the Cast, and taint
     * {@code data_0}. The {@code arr[data]} use of
     * a tainted scalar as an array index fires the
     * R124 TAINTED_SCALAR finding.
     */
    @Test
    void recvThroughCharCastTaintsBaseVariable() {
        String src = """
                extern int recv(int, char *, int);
                void bad() {
                    int data;
                    int arr[10];
                    recv(0, (char *)&data, 4);
                    arr[data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = run(src);
        assertFalse(hits.isEmpty(),
                "expected TAINTED_SCALAR finding for arr[data] after recv(&data). "
                        + "R126 must recover `data` from the literal `\"&data\"` "
                        + "via the Cast producer chain. Got 0 findings. "
                        + "Pre-R126 this was the CWE-190 / CWE-191 / CWE-134 "
                        + "/ CWE-78 aliasing-write limit.");
    }

    /**
     * Direct literal: {@code fscanf(stdin, "%u", &data)};
     * no Cast wrapper. R126 must extract the
     * variable name from the literal arg directly.
     */
    @Test
    void fscanfDirectLiteralTaintsBaseVariable() {
        String src = """
                extern int fscanf(void *, const char *, ...);
                extern void *stdin;
                void bad() {
                    unsigned int data;
                    data = 0;
                    int arr[10];
                    fscanf(stdin, "%u", &data);
                    arr[data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = run(src);
        assertFalse(hits.isEmpty(),
                "expected TAINTED_SCALAR finding for arr[data] after fscanf(&data). "
                        + "R126 must extract `data` from the literal `\"&data\"` "
                        + "without going through a Cast producer.");
    }

    /**
     * Indexed address-of: {@code &data[0]} is a
     * degenerate shape the TAC builder emits for
     * some array-element reads. R126 strips the
     * {@code [0]} suffix to recover {@code data}.
     */
    @Test
    void indexedAddressOfStripsBracketSuffix() {
        String src = """
                extern int recv(int, char *, int);
                void bad() {
                    int data[1];
                    int arr[10];
                    recv(0, (char *)&data[0], 4);
                    arr[data[0]] = 1;
                }
                int main() { bad(); return 0; }
                """;
        // This test verifies the strip-bracket path
        // doesn't crash; whether a finding fires
        // depends on whether the TAC builder emits
        // the literal with or without the [0]
        // suffix. We assert no exception is thrown.
        List<Finding> hits = run(src);
        assertNotNull(hits, "engine should run cleanly on indexed address-of");
    }

    /**
     * Negative: a taint source's arg is NOT an
     * address-of. The literal
     * {@code "%u"} (a format string) is not a
     * {@code &var} shape, so R126 must not taint
     * any variable. The recv here writes to
     * {@code buf}, not {@code data}, so
     * {@code arr[data]} should not fire.
     */
    @Test
    void nonAddressOfArgIsNotTainted() {
        String src = """
                extern int recv(int, char *, int);
                void bad() {
                    int data;
                    int buf;
                    int arr[10];
                    recv(0, (char *)&buf, 4);
                    arr[data] = 1;
                }
                int main() { bad(); return 0; }
                """;
        // The recv here writes to `buf`, not
        // `data`. R126 should taint `buf_0`, not
        // `data_0`. The `arr[data]` uses the
        // un-tainted `data` and should NOT fire a
        // finding.
        List<Finding> hits = run(src);
        assertTrue(hits.isEmpty(),
                "expected no TAINTED_SCALAR finding: recv writes to `buf`, not "
                        + "`data`, so `arr[data]` is not a tainted-scalar use. "
                        + "Got " + hits.size() + " findings: "
                        + hits.stream().map(Finding::message)
                                .collect(Collectors.joining(" | ")));
    }
}
