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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R269: one answer for "is this arm dead", and the arithmetic domain of a
 * constant.
 *
 * <p>Two things the Juliet CWE-191 corpus measured:</p>
 *
 * <ol>
 *   <li><b>The dead-arm decision used to be answered three times, three
 *       ways.</b> The sparse constant propagation, the checker's
 *       cross-block "is there a call between the definition and the use?"
 *       walk, and the Z3 model of a merge Phi each decided on their own
 *       which edge a constant-condition branch leaves open. They
 *       disagreed, and the disagreement turned the Juliet {@code goodG2B}
 *       variants into false positives. {@link CfgLiveness} is now the
 *       single answer all three consult.</li>
 *
 *   <li><b>A constant has to be read in the domain of its type.</b> An
 *       {@code unsigned int} variable holds the value modulo 2^32, so
 *       {@code -2} stored in one is {@code 4294967294}. The checker
 *       used to subtract it as a signed number and then judge the result
 *       against the unsigned range, which is the wrong question twice
 *       over.</li>
 * </ol>
 */
class R269DeadArmAndTypeDomainTest {

    private static final String SOURCE_DECL =
            "extern void printLine(const char *);\n"
          + "extern void printUnsignedLine(unsigned int);\n"
          + "extern void printIntLine(int);\n";

    private static TacProgram build(String body) {
        IASTTranslationUnit tu = TacDemo.parse(SOURCE_DECL + body);
        return new TacBuilder().build(tu);
    }

    private static TacFunction onlyFunction(String body) {
        TacProgram prog = build(body);
        assertEquals(1, prog.functions().size(), "expected exactly one function");
        return prog.functions().get(0);
    }

    /** The label of the block that holds the function's Phi, or null. */
    private static TacInstruction.Phi mergePhi(TacFunction fn) {
        for (var b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Phi p) return p;
            }
        }
        return null;
    }

    // ────────────── the shared dead-arm answer ──────────────

    @Test
    void aConstantBranchLeavesOneArmUnreachable() {
        TacFunction fn = onlyFunction("""
                void f() {
                    int data = 0;
                    if (0) {
                        printLine("dead");
                    } else {
                        data = 7;
                    }
                }
                """);
        CfgLiveness live = CfgLiveness.of(fn);
        assertTrue(live.cfgClosed(), "a well-formed function has a closed CFG");
        assertFalse(live.reachableLabels().contains("if_then_1"),
                "the false arm of `if (0)` must be unreachable: "
                        + live.reachableLabels());
        assertTrue(live.reachableLabels().contains("if_else_2"),
                "the else arm must stay reachable: " + live.reachableLabels());
    }

    @Test
    void anUnknownConditionKeepsBothArms() {
        TacFunction fn = onlyFunction("""
                void f(int c) {
                    int data = 0;
                    if (c) {
                        data = 7;
                    } else {
                        data = 9;
                    }
                }
                """);
        CfgLiveness live = CfgLiveness.of(fn);
        assertTrue(live.reachableLabels().contains("if_then_1"),
                "an unknown condition leaves both arms live: "
                        + live.reachableLabels());
        assertTrue(live.reachableLabels().contains("if_else_2"),
                "an unknown condition leaves both arms live: "
                        + live.reachableLabels());
    }

    @Test
    void theMergeKeepsOnlyTheLiveIncoming() {
        TacFunction fn = onlyFunction("""
                void f() {
                    int data = 0;
                    if (0) {
                        printLine("dead");
                    } else {
                        data = 7;
                    }
                }
                """);
        TacInstruction.Phi phi = mergePhi(fn);
        assertNotNull(phi, "the join must carry a Phi");
        List<TacInstruction.Phi.Incoming> live =
                CfgLiveness.of(fn).liveIncoming(phi);
        assertEquals(1, live.size(),
                "only the live arm may reach the merge, got " + live);
        assertEquals("if_else_2", live.get(0).predecessorLabel(),
                "the surviving incoming must come from the else arm");
    }

    // ────────────── the arithmetic domain of a constant ──────────────

    /**
     * The findings the integer-overflow checker reports.
     *
     * <p>The checker words the same defect differently depending on
     * which path found it: the Z3 query says "Integer underflow
     * (CWE-191): integer subtract may underflow below ...", while the
     * value-based paths say "Integer overflow: assignment stores risky
     * arithmetic ..." / "... arithmetic result flows into ...". All of
     * them are the integer-overflow checker, so the filter has to
     * cover all three wordings.</p>
     */
    private static List<String> integerFindings(List<Finding> findings) {
        List<String> out = new ArrayList<>();
        for (Finding f : findings) {
            if (f.function() == null || f.function().name() == null) continue;
            String msg = f.message() == null ? "" : f.message();
            if (msg.startsWith("Integer overflow:")
                    || msg.contains("underflow")) {
                out.add(msg);
            }
        }
        return out;
    }

    /**
     * Run the integer-overflow checker over one function. The taint
     * checker is in the registry because the constant propagation rides
     * on its engine-level hook - the same wiring the corpus runner has.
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

    /**
     * The Juliet {@code goodG2B1} shape of the unsigned family: the live
     * arm stores {@code -2} into an {@code unsigned int}, which is
     * {@code 4294967294} in that type's domain. Subtracting one from it
     * does not underflow.
     */
    @Test
    void anUnsignedValueIsReadInTheUnsignedDomain() {
        List<Finding> findings = runOverflowChecker("""
                void goodG2B1() {
                    unsigned int data;
                    data = 0;
                    if (0) {
                        printLine("Benign, fixed string");
                    } else {
                        data = -2;
                    }
                    if (1) {
                        unsigned int result = data - 1;
                        printUnsignedLine(result);
                    }
                }
                """);
        assertTrue(integerFindings(findings).isEmpty(),
                "expected no underflow finding, got: "
                        + integerFindings(findings));
    }

    /**
     * Negative control: the same type, but the value really is the
     * minimum, so the subtraction underflows and has to be reported.
     */
    @Test
    void anUnsignedMinimumMinusOneIsStillReported() {
        List<Finding> findings = runOverflowChecker("""
                void bad() {
                    unsigned int data;
                    data = 0;
                    if (1) {
                        data = 0;
                    }
                    if (1) {
                        unsigned int result = data - 1;
                        printUnsignedLine(result);
                    }
                }
                """);
        assertFalse(integerFindings(findings).isEmpty(),
                "expected the underflow to be reported, got: "
                        + integerFindings(findings));
    }

    /**
     * The narrow-type counterpart: a {@code short} at its minimum minus
     * one underflows at the short width, and the operand has to carry
     * the short type for the checker to ask about {@code SHRT_MIN}.
     */
    @Test
    void aShortMinimumMinusOneIsReported() {
        List<Finding> findings = runOverflowChecker("""
                void bad() {
                    short data;
                    data = 0;
                    if (1) {
                        data = -32768;
                    }
                    if (1) {
                        short result = data - 1;
                        printIntLine(result);
                    }
                }
                """);
        assertFalse(integerFindings(findings).isEmpty(),
                "expected the underflow to be reported, got: "
                        + integerFindings(findings));
    }
}
