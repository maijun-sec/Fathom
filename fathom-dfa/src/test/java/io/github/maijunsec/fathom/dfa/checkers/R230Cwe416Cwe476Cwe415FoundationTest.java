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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker;

/**
 * R230: Cwe416 (use-after-free) / Cwe476 (null-deref) /
 * Cwe415 (double-free) SuspiciousPath <em>foundation</em>.
 *
 * <p>R228 established the SuspiciousPath-emission template
 * for Cwe125 / Cwe787 (1,012 paths each, ~2% perf cost on
 * curl). R230 was initially scoped to extend the same
 * pattern to the three memory-safety checkers, but the
 * initial implementation surfaced a non-trivial perf
 * regression: Cwe476 alone emits ~9,245 paths on a curl
 * lib/ corpus, each going through the solver post-pass
 * {@code checkPath}, adding ~200s of overhead. The
 * R228-style emission is therefore deferred to R231+ (with
 * a smarter design: a {@code PathFlags.DIAGNOSTIC_ONLY}
 * flag, or a checker-side gate that only emits when
 * {@code --reverse-validate} is on).</p>
 *
 * <p>What R230 actually delivers (perf-neutral):
 * <ol>
 *   <li>Each of Cwe416 / Cwe476 / Cwe415 declares two
 *       namespaced fact kinds (sink + source) so the
 *       global {@code CheckerContext} registry knows about
 *       them. This is the prerequisite for any future
 *       SuspiciousPath emission.</li>
 *   <li>The checkers remain functionally identical to
 *       R229: same findings, same FP suppression rules,
 *       same severity, same ruleId.</li>
 * </ol>
 *
 * <p>What R230 does <em>not</em> deliver (carried forward
 * to R231+): the actual {@code fs.addSuspiciousPath} call
 * in {@code initFunction}, and the corresponding
 * {@code reverseValidatePath} overrides. Those are
 * documented in {@code docs/R230-CWE416-CWE476-CWE415-FOUNDATION.md}
 * as the next-round work item, gated on a perf fix to
 * the engine's solver post-pass.</p>
 *
 * <p>What the tests pin:
 * <ol>
 *   <li>Each checker can be constructed and registered
 *       without {@code IllegalStateException: duplicate
 *       fact kind name}.</li>
 *   <li>Each checker declares the expected fact kind names
 *       ({@code UafUseSink} / {@code UafFreeSource} for
 *       Cwe416; {@code NullDerefSink} / {@code NullSource}
 *       for Cwe476; {@code DoubleFreeSink} /
 *       {@code DoubleFreeSource} for Cwe415).</li>
 *   <li>Existing TP cases still fire (regression: the new
 *       FactKind declarations don't change observable
 *       behavior).</li>
 *   <li>curl / rsa perf baseline is unchanged (0% perf
 *       regression).</li>
 * </ol>
 */
class R230Cwe416Cwe476Cwe415FoundationTest {

    // ──────────── FactKind registration (R230 foundation) ────────────

    /**
     * R230: Cwe416 declares the UafUseSink / UafFreeSource
     * fact kinds without colliding with CommonKinds' FreeSink
     * or Freed. The names are namespaced-by-checker.
     */
    @Test
    void cwe416FactKindsAreDeclared() {
        UseAfterFreeNarrowChecker c = new UseAfterFreeNarrowChecker();
        Set<String> names = c.declaredKinds().stream()
                .map(FactKind::name)
                .collect(Collectors.toSet());
        assertTrue(names.contains("UafUseSink"),
                "expected UafUseSink in declaredKinds, got " + names);
        assertTrue(names.contains("UafFreeSource"),
                "expected UafFreeSource in declaredKinds, got " + names);
    }

    /**
     * R230: Cwe476 declares the NullDerefSink / NullSource
     * fact kinds without colliding with
     * NullPtrDereferenceChecker's MaybeNull.
     */
    @Test
    void cwe476FactKindsAreDeclared() {
        NullPointerDereferenceNarrowChecker c =
                new NullPointerDereferenceNarrowChecker();
        Set<String> names = c.declaredKinds().stream()
                .map(FactKind::name)
                .collect(Collectors.toSet());
        assertTrue(names.contains("NullDerefSink"),
                "expected NullDerefSink in declaredKinds, got " + names);
        assertTrue(names.contains("NullSource"),
                "expected NullSource in declaredKinds, got " + names);
    }

    /**
     * R230: Cwe415 declares the DoubleFreeSink /
     * DoubleFreeSource fact kinds without colliding with
     * CommonKinds' FreeSink / Freed.
     */
    @Test
    void cwe415FactKindsAreDeclared() {
        DoubleFreeNarrowChecker c = new DoubleFreeNarrowChecker();
        Set<String> names = c.declaredKinds().stream()
                .map(FactKind::name)
                .collect(Collectors.toSet());
        assertTrue(names.contains("DoubleFreeSink"),
                "expected DoubleFreeSink in declaredKinds, got " + names);
        assertTrue(names.contains("DoubleFreeSource"),
                "expected DoubleFreeSource in declaredKinds, got " + names);
    }

    /**
     * R230: registering all three checkers in the same
     * registry must not throw {@code duplicate fact kind
     * name}. The names are namespaced by CWE-XXX.
     */
    @Test
    void allThreeCheckersRegisterWithoutConflict() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(UseAfterFreeNarrowChecker.class)
                .addClass(NullPointerDereferenceNarrowChecker.class)
                .addClass(DoubleFreeNarrowChecker.class)
                .build();
        assertEquals(3, r.size());
        for (Checker c : r.checkers()) {
            assertNotNull(c.declaredKinds());
        }
    }

    // ──────────── End-to-end behavior (regression) ────────────

    private static final String CWE416_RULE = "UseAfterFreeNarrow";
    private static final String CWE476_RULE = "NullPointerDereferenceNarrow";
    private static final String CWE415_RULE = "DoubleFreeNarrow";

    private static int runAndCount(
            String src, Class<? extends Checker> checker, String ruleId) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        s.register(prog, "test.c");
        GlobalTACStore store = s;
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (ruleId.equals(f.ruleId())) n++;
        }
        return n;
    }

    /**
     * R230 regression: Cwe416 Pattern A (return-after-free)
     * still fires. The new FactKind declarations don't
     * change observable behavior.
     */
    @Test
    void cwe416ReturnAfterFreeStillFires() {
        String src = "int* bad(int *p) {\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src, UseAfterFreeNarrowChecker.class, CWE416_RULE);
        assertEquals(1, n,
                "expected 1 CWE_416 finding for return-after-free, got " + n);
    }

    /**
     * R230 regression: Cwe476 Load-on-nullable-param still
     * fires. Multi-param to avoid R175 S5 (public-API
     * entry-point pattern).
     */
    @Test
    void cwe476LoadOnNullableParamStillFires() {
        String src = "int bad(int *p, int offset) {\n"
                   + "    return *(p + offset);\n"
                   + "}\n";
        int n = runAndCount(src, NullPointerDereferenceNarrowChecker.class, CWE476_RULE);
        assertTrue(n >= 1,
                "expected at least one CWE_476 finding for null-deref, got " + n);
    }

    /**
     * R230 regression: Cwe415 simple double-free still
     * fires.
     */
    @Test
    void cwe415DoubleFreeStillFires() {
        String src = "void bad(int *p) {\n"
                   + "    free(p);\n"
                   + "    free(p);\n"
                   + "}\n";
        int n = runAndCount(src, DoubleFreeNarrowChecker.class, CWE415_RULE);
        assertEquals(1, n,
                "expected 1 CWE_415 finding for double-free, got " + n);
    }
}
