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

import java.util.List;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker;

/**
 * R135: unit tests for the BAD_EQ check capability
 * (P1, CWE-697). The tests run the full
 * {@link AnalysisEngine} with
 * {@link DefaultCheckerRegistry#badEqOnly()}, so
 * findings come exclusively from
 * {@link BadEqChecker}.
 *
 * <p>Test pattern: the source declares an enum type,
 * then uses an enum-typed var in a bitwise-AND
 * expression — the canonical the C++ BAD_EQ
 * pattern. The checker fires a finding at the
 * {@code BinaryOp(BITAND, ...)} instruction. Negative
 * controls exercise the same enum var in a
 * {@code ==} comparison (which is correct) and the
 * same enum var in an arithmetic expression
 * (which is also correct).</p>
 */
class R135BadEqCheckerTest {

    private static final String BAD_EQ_RULE_ID =
            BadEqChecker.ruleIdForFinding();

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    private static List<Finding> runBadEq(String src) {
        GlobalTACStore store = storeOf(src);
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.badEqOnly(),
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(0).build());
        FindingReporter reporter = engine.run();
        return reporter.findings().stream()
                .filter(f -> BAD_EQ_RULE_ID.equals(f.ruleId()))
                .collect(Collectors.toList());
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        throw new AssertionError("function '" + name + "' not found");
    }

    /**
     * The canonical CWE-697 pattern: an enum-typed var
     * is used in {@code c & 0x1} inside a branch
     * condition. The developer almost certainly meant
     * {@code c == 0x1} (or {@code c == RED}).
     */
    @Test
    void enumVarAndLiteralInBranchFiresFinding() {
        String src = """
                enum Color { RED, GREEN, BLUE };
                void bad(void) {
                    enum Color c = RED;
                    if (c & 0x1) {
                        /* FLAW: should be c == 0x1 */
                    }
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runBadEq(src);
        assertFalse(hits.isEmpty(),
                "expected at least one BAD_EQ finding for `c & 0x1`");
        assertTrue(hits.get(0).message().contains("'&'"),
                "expected '&' in message, got: " + hits.get(0).message());
        assertTrue(hits.get(0).message().contains("c"),
                "expected 'c' (the enum-typed var) in message, got: "
                        + hits.get(0).message());
    }

    /**
     * Symmetric form: literal on the LHS, enum var on
     * the RHS. Both {@code c & 0x1} and {@code 0x1 & c}
     * should fire.
     */
    @Test
    void literalAndEnumVarFiresFinding() {
        String src = """
                enum Color { RED, GREEN, BLUE };
                void bad(void) {
                    enum Color c = RED;
                    if (0x1 & c) {
                        /* FLAW: should be c == 0x1 */
                    }
                }
                int main() { bad(); return 0; }
                """;
        List<Finding> hits = runBadEq(src);
        assertFalse(hits.isEmpty(),
                "expected BAD_EQ finding for `0x1 & c`");
    }

    /**
     * Negative: the same enum var used in an {@code ==}
     * comparison is correct — no BAD_EQ finding.
     */
    @Test
    void enumVarEqualsLiteralDoesNotFire() {
        String src = """
                enum Color { RED, GREEN, BLUE };
                void good(void) {
                    enum Color c = RED;
                    if (c == 0x1) {
                        /* CORRECT: equality, not bitwise AND */
                    }
                }
                int main() { good(); return 0; }
                """;
        List<Finding> hits = runBadEq(src);
        assertTrue(hits.isEmpty(),
                "no bitwise AND on enum → 0 BAD_EQ findings, got: "
                        + hits.stream().map(Finding::message)
                                .collect(Collectors.joining(" | ")));
    }

    /**
     * Negative: an int var (not enum-tagged) used in
     * bitwise AND is correct (the C standard idiom for
     * bit-flag checks). No BAD_EQ finding because the
     * var is not enum-typed.
     */
    @Test
    void intVarAndLiteralDoesNotFire() {
        String src = """
                void good(int flags) {
                    if (flags & 0x1) {
                        /* CORRECT: int bit-flag check */
                    }
                }
                int main() { good(0); return 0; }
                """;
        List<Finding> hits = runBadEq(src);
        assertTrue(hits.isEmpty(),
                "int flags & 0x1 is not BAD_EQ; got: "
                        + hits.stream().map(Finding::message)
                                .collect(Collectors.joining(" | ")));
    }

    /**
     * Edge: an enum-typed var in an arithmetic
     * expression ({@code c + 1}) is not BAD_EQ. The
     * checker only fires on bitwise AND, not on
     * arithmetic.
     */
    @Test
    void enumVarArithmeticDoesNotFire() {
        String src = """
                enum Color { RED, GREEN, BLUE };
                void f(void) {
                    enum Color c = RED;
                    int x = c + 1;
                    (void)x;
                }
                int main() { f(); return 0; }
                """;
        List<Finding> hits = runBadEq(src);
        assertTrue(hits.isEmpty(),
                "c + 1 is not BAD_EQ; got: "
                        + hits.stream().map(Finding::message)
                                .collect(Collectors.joining(" | ")));
    }

    /**
     * The R135 checker relies on the per-TacVar enum
     * tag set populated by R134. Manually injecting a
     * tag via the public {@link TacFunction#recordEnumTag}
     * API is enough to drive the checker — the test
     * covers the "checker without translator-time tag
     * propagation" path used by future R135+ work
     * (e.g. expression-side enum tag propagation
     * where the init RHS is an enumerator constant).
     */
    @Test
    void manuallyTaggedEnumVarAndLiteralFiresFinding() {
        String src = """
                void f(void) {
                    int x = 0;
                    if (x & 0x1) {
                        /* FLAW: x is enum-tagged manually */
                    }
                }
                int main() { f(); return 0; }
                """;
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        // Manually tag every TacVar named "x" in the
        // function with the enum "Color". R134's
        // translator didn't tag (the source has no
        // `enum Color` declaration), but the R135
        // checker's consumer pattern is the same.
        TacFunction f = findFn(p, "f");
        for (var block : f.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign a) {
                    if (a.target() instanceof TacOperand.TacVar tv
                            && "x".equals(tv.name())) {
                        f.recordEnumTag(tv, "Color");
                    }
                }
            }
        }
        AnalysisEngine engine = new AnalysisEngine(s,
                DefaultCheckerRegistry.badEqOnly(),
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(0).build());
        FindingReporter reporter = engine.run();
        List<Finding> hits = reporter.findings().stream()
                .filter(f2 -> BAD_EQ_RULE_ID.equals(f2.ruleId()))
                .collect(Collectors.toList());
        assertFalse(hits.isEmpty(),
                "expected BAD_EQ finding for manually-tagged x & 0x1");
        assertNotNull(hits.get(0).atInstruction());
    }
}
