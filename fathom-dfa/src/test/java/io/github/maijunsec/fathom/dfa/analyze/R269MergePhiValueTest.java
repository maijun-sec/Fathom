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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R269: the merge Phi the TAC now emits at every join has to be
 * visible to the analyses that follow a definition chain, or the
 * joined variable becomes an unknown value and every check that
 * relied on it loses precision.
 *
 * <p>Two gaps made the R269 TAC fix a net loss on the corpus
 * before this round:</p>
 *
 * <ol>
 *   <li><b>The constant propagation did not fold the relational
 *       operators.</b> C evaluates {@code 5 == 5} to 1 and
 *       {@code 5 != 5} to 0, but the folder only handled the
 *       arithmetic operators, so a constant condition stayed
 *       UNKNOWN, the dead-edge pruning never fired, and the merge
 *       joined the two arms' different values into UNKNOWN.</li>
 *   <li><b>The Z3 definition chain stopped at a Phi.</b> The
 *       merged variable had no definition, so no constraint tied it
 *       to its incoming values and Z3 was free to pick any value
 *       for it - which is how a correct {@code data = -2; result =
 *       data * 2} turned into an underflow finding.</li>
 * </ol>
 *
 * <p>The tests below pin both halves, plus a negative control:
 * the bad variant of the same shape must still be reported.</p>
 */
class R269MergePhiValueTest {

    private static final String SOURCE_DECL =
            "extern void printLine(const char *);\n" +
            "extern void printHexCharLine(char);\n" +
            "extern void printLongLongLine(long long);\n";

    private static TacFunction buildFunction(String body) {
        String program = SOURCE_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        TacProgram prog = new TacBuilder().build(tu);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function");
        return prog.functions().get(0);
    }

    /**
     * The function called {@code name} out of a source that holds
     * more than one.
     */
    private static TacFunction buildFunctionNamed(String body, String name) {
        String program = SOURCE_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        TacProgram prog = new TacBuilder().build(tu);
        for (TacFunction fn : prog.functions()) {
            if (fn.name().equals(name)) return fn;
        }
        throw new AssertionError("no function named '" + name + "'; have: "
                + prog.functions().stream().map(TacFunction::name).toList());
    }

    /**
     * The value of the newest SSA version of {@code varName} in the
     * constant propagation's environment.
     */
    private static ConstantPropagation.ConstantValue latestOf(
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env,
            String varName) {
        TacOperand.TacVar key = null;
        for (TacOperand.TacVar v : env.keySet()) {
            if (!v.name().equals(varName)) continue;
            if (key == null || v.version() > key.version()) key = v;
        }
        assertNotNull(key, "var '" + varName + "' not in env; have: "
                + env.keySet().stream()
                        .map(TacOperand.TacVar::name).toList());
        return env.get(key);
    }

    // ────────────── relational operators fold ──────────────

    @Test
    void constantComparisonFoldsToItsBooleanValue() {
        TacFunction fn = buildFunction("""
                void f() {
                    int eq = (5 == 5);
                    int ne = (5 != 5);
                    int lt = (3 < 5);
                    int ge = (5 >= 5);
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(1),
                latestOf(env, "eq"));
        assertEquals(ConstantPropagation.ConstantValue.intValue(0),
                latestOf(env, "ne"));
        assertEquals(ConstantPropagation.ConstantValue.intValue(1),
                latestOf(env, "lt"));
        assertEquals(ConstantPropagation.ConstantValue.intValue(1),
                latestOf(env, "ge"));
    }

    @Test
    void comparisonOfNonConstantsStaysUnknown() {
        TacFunction fn = buildFunction("""
                void f(int a, int b) {
                    int eq = (a == b);
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                latestOf(env, "eq"));
    }

    // ────────────── merge Phi under a constant branch ──────────────

    @Test
    void mergePhiUnderConstantConditionKeepsSurvivingArmValue() {
        // The `if (5 != 5)` arm never runs, so the merge only sees
        // the value the else arm wrote.
        TacFunction fn = buildFunction("""
                void f() {
                    int data = -1;
                    if (5 != 5) {
                        printLine("dead");
                    } else {
                        data = 7;
                    }
                    int r = 100 / data;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(7),
                latestOf(env, "data"));
    }

    @Test
    void mergePhiUnderUnknownConditionIsUnknown() {
        TacFunction fn = buildFunction("""
                void f(int c) {
                    int data = -1;
                    if (c) {
                        data = 3;
                    } else {
                        data = 7;
                    }
                    int r = 100 / data;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.UNKNOWN,
                latestOf(env, "data"));
    }

    @Test
    void mergePhiWithAgreeingArmsKeepsTheConstant() {
        TacFunction fn = buildFunction("""
                void f(int c) {
                    int data = -1;
                    if (c) {
                        data = 7;
                    } else {
                        data = 7;
                    }
                    int r = 100 / data;
                }
                """);
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(fn);
        assertEquals(ConstantPropagation.ConstantValue.intValue(7),
                latestOf(env, "data"));
    }

    // ────────────── end to end: no false underflow, still a true one ──────────────

    /**
     * The Juliet CWE-191 {@code goodG2B1} shape: the good source
     * (a value that cannot underflow) reaches the sink through a
     * join. The join must not cost the analysis the value.
     */
    @Test
    void goodSourceBehindAJoinIsNotReportedAsUnderflow() {
        List<Finding> findings = runOverflowChecker("""
                void goodG2B1() {
                    char data;
                    data = ' ';
                    if (5 != 5) {
                        printLine("Benign, fixed string");
                    } else {
                        data = -2;
                    }
                    if (5 == 5) {
                        if (data < 0) {
                            char result = data * 2;
                            printHexCharLine(result);
                        }
                    }
                }
                """);
        assertTrue(underflowMessages(findings).isEmpty(),
                "expected no underflow finding, got: "
                        + underflowMessages(findings));
    }

    /**
     * Negative control: the same shape with the bad source still
     * has to be reported. A fix that only silences the good case
     * would lose the true positive.
     */
    @Test
    void badSourceBehindAJoinIsStillReportedAsUnderflow() {
        List<Finding> findings = runOverflowChecker("""
                void badG2B1() {
                    char data;
                    data = ' ';
                    if (5 != 5) {
                        printLine("Benign, fixed string");
                    } else {
                        data = -128;
                    }
                    if (5 == 5) {
                        if (data < 0) {
                            char result = data * 2;
                            printHexCharLine(result);
                        }
                    }
                }
                """);
        assertTrue(!underflowMessages(findings).isEmpty(),
                "expected the bad source to be reported as an underflow");
    }

    private static List<String> underflowMessages(List<Finding> findings) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.function() == null || f.function().name() == null) continue;
            String msg = f.message() == null ? "" : f.message();
            if (msg.contains("underflow")) out.add(msg);
        }
        return out;
    }

    /**
     * The Juliet CWE-190 "43 / 62" families: the value reaches the
     * sink through a C++ reference parameter. The constant propagation
     * still reports the variable's initial value, because it does not
     * model the write-through, so a suppression that trusts that
     * constant would drop a true positive.
     */
    @Test
    void valueWrittenThroughAReferenceParameterIsStillReported() {
        List<Finding> findings = runOverflowChecker("""
                void badSource(long long &data) {
                    data = 9223372036854775807LL;
                }
                void bad() {
                    long long data = 0;
                    badSource(data);
                    long long result = data + 1;
                    printLongLongLine(result);
                }
                """);
        assertTrue(!overflowMessages(findings).isEmpty(),
                "expected the overflow to be reported, got: "
                        + overflowMessages(findings));
    }

    /**
     * The same shape with a small value: the write-through makes the
     * value safe, and the analysis must stay quiet.
     *
     * <p>Disabled on purpose: this is the behaviour the round after
     * this one has to deliver, and it cannot hold yet. The TAC
     * records no reference-ness on a parameter - the call site is
     * {@code call_0 = goodSource_0(data_1)}, an ordinary
     * by-value argument - so the callee's write never reaches the
     * caller's variable and the value stays unknown at the sink.
     * The finding this test expects to be absent is reported at
     * HEAD as well (the coarse "a call sits between the definition
     * and the use" guard drops the constant), so it is a
     * pre-existing false positive rather than a regression of this
     * round. {@link #theCallersVariableDoesNotSeeTheCalleesWriteThrough()}
     * pins the missing capability instead.</p>
     */
    @Disabled("R270: the TAC does not model the write-through of a C++ "
            + "reference parameter, so the value the callee wrote is "
            + "unknown at the call site")
    @Test
    void valueWrittenThroughAReferenceParameterIsNotOverReported() {
        List<Finding> findings = runOverflowChecker("""
                void goodSource(long long &data) {
                    data = 2;
                }
                void good() {
                    long long data = 0;
                    goodSource(data);
                    long long result = data + 1;
                    printLongLongLine(result);
                }
                """);
        assertTrue(overflowMessages(findings).isEmpty(),
                "expected no overflow finding, got: "
                        + overflowMessages(findings));
    }

    /**
     * The capability gap behind the disabled test above, stated as
     * a fact about the current TAC: the call passes the variable as
     * an ordinary argument and the caller's variable keeps the value
     * it had <em>before</em> the call.
     *
     * <p>When the reference parameter's write-through is modelled,
     * the caller's variable becomes 2 and this test has to change -
     * that is the point of writing it down.</p>
     */
    @Test
    void theCallersVariableDoesNotSeeTheCalleesWriteThrough() {
        TacFunction caller = buildFunctionNamed("""
                void goodSource(long long &data) {
                    data = 2;
                }
                void good() {
                    long long data = 0;
                    goodSource(data);
                    long long result = data + 1;
                    printLongLongLine(result);
                }
                """, "good");
        Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env =
                ConstantPropagation.analyze(caller);
        // The value before the call, not the 2 the callee wrote.
        assertEquals(ConstantPropagation.ConstantValue.intValue(0),
                latestOf(env, "data"),
                "expected the caller's variable to keep its pre-call "
                        + "value: the write-through is not modelled yet");
    }

    private static List<String> overflowMessages(List<Finding> findings) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.function() == null || f.function().name() == null) continue;
            String msg = f.message() == null ? "" : f.message();
            if (msg.startsWith("Integer overflow:")) out.add(msg);
        }
        return out;
    }

    /**
     * Run the integer-overflow checker over one function. The
     * taint checker is in the registry because the constant
     * propagation rides on its engine-level hook - the same wiring
     * the corpus runner has.
     */
    private static List<Finding> runOverflowChecker(String body) {
        TacProgram prog = new TacBuilder().build(
                TacDemo.parse(SOURCE_DECL + body));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        CheckerRegistry reg = CheckerRegistry.builder()
                .addInstance(new TaintChecker())
                .addInstance(new IntegerOverflowChecker())
                .build();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }
}
