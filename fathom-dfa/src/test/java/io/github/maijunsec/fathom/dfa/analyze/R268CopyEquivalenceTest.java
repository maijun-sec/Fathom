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

import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R268: gate for the copy equivalence ported from Plumb
 * ({@code org.plumb.dfa.points.CopyEquivalence}) and for its use in the
 * null-pointer checker.
 *
 * <p>Two things are pinned here:</p>
 * <ol>
 *   <li>the union-find's semantics - an assignment makes two names the same
 *       reference, a fresh allocation does not, and the relation does not
 *       cross a function boundary;</li>
 *   <li>the checker's behaviour - a null check on one name silences the
 *       dereference of a name it was copied to, and does <em>not</em> silence
 *       a dereference that has no check at all.</li>
 * </ol>
 *
 * <p><b>The negative control.</b> R268-6 and R268-9 are the two cases the
 * port is supposed to change. Run this class against the engine <em>without</em>
 * the port and they must fail: on the unpatched engine the alias shape
 * reports one finding (R268-6) and the member shape reports two (R268-9),
 * while the patched engine reports none. The other cases must pass on both
 * sides - they are the true positives that must survive.</p>
 */
class R268CopyEquivalenceTest {

    private static TacProgram program(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    private static TacFunction firstFn(String src) {
        return program(src).functions().get(0);
    }

    /** The first variable with this name in the function, or null. */
    private static TacOperand.TacVar varNamed(TacFunction fn, String name) {
        for (TacOperand.TacVar v : fn.parameters()) {
            if (v.name().equals(name)) return v;
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar def = definedVar(ins);
                if (def != null && def.name().equals(name)) return def;
            }
        }
        return null;
    }

    private static TacOperand.TacVar definedVar(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a && a.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Call c && c.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Load l && l.target() instanceof TacOperand.TacVar v) {
            return v;
        }
        // Alloca.target() is already declared as TacVar, so an instanceof on it would be an
        // unconditional pattern - a Java 21 form the module does not compile with.
        if (ins instanceof TacInstruction.Alloca a) {
            return a.target();
        }
        return null;
    }

    // ---------------------------------------------------------------
    // 1. an assignment makes two names the same reference
    // ---------------------------------------------------------------
    @Test
    @DisplayName("R268-1: an assignment makes two names the same reference")
    void assignmentUnionsTheTwoNames() {
        String src = "void f(int *a) {\n"
                   + "    int *b = a;\n"
                   + "    *b = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar a = varNamed(fn, "a");
        TacOperand.TacVar b = varNamed(fn, "b");
        assertNotNull(a, "parameter a not found");
        assertNotNull(b, "local b not found");
        CopyEquivalence eq = CopyEquivalence.of(List.of(fn));
        assertTrue(eq.sameReference(fn.qualifiedName(), a, b),
                "b is a copy of a, so they are the same reference");
        assertTrue(eq.sameReference(fn.qualifiedName(), b, a),
                "the relation is symmetric");
    }

    // ---------------------------------------------------------------
    // 2. a fresh allocation is a new reference and never merges
    // ---------------------------------------------------------------
    @Test
    @DisplayName("R268-2: a fresh allocation does not merge with the name it was copied from")
    void freshAllocationDoesNotMerge() {
        String src = "void f(int *a) {\n"
                   + "    int *b = (int *)malloc(4);\n"
                   + "    *b = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar a = varNamed(fn, "a");
        TacOperand.TacVar b = varNamed(fn, "b");
        assertNotNull(a);
        assertNotNull(b);
        CopyEquivalence eq = CopyEquivalence.of(List.of(fn));
        assertFalse(eq.sameReference(fn.qualifiedName(), a, b),
                "a fresh allocation is a new reference");
    }

    // ---------------------------------------------------------------
    // 3. the relation is per function
    // ---------------------------------------------------------------
    @Test
    @DisplayName("R268-3: two functions' copies never merge with each other")
    void relationDoesNotCrossFunctions() {
        TacProgram prog = program("void g(int *a) {\n"
                                + "    int *b = a;\n"
                                + "    *b = 1;\n"
                                + "}\n"
                                + "void h(int *a) {\n"
                                + "    int *b = a;\n"
                                + "    *b = 2;\n"
                                + "}\n");
        assertTrue(prog.functions().size() >= 2, "expected two functions");
        TacFunction g = prog.functions().get(0);
        TacFunction h = prog.functions().get(1);
        CopyEquivalence eq = CopyEquivalence.of(prog.functions());
        // The union-find's node is (function, name), so each function has its own class of
        // {a, b}. If the function were not part of the key, the two classes would merge and
        // both would hold four variables.
        var gClass = eq.classOf(g.qualifiedName(), varNamed(g, "a"));
        var hClass = eq.classOf(h.qualifiedName(), varNamed(h, "a"));
        assertEquals(2, gClass.size(),
                "g's class is {a, b} and nothing else: " + gClass);
        assertEquals(2, hClass.size(),
                "h's class is {a, b} and nothing else: " + hClass);
        assertTrue(eq.sameReference(g.qualifiedName(), varNamed(g, "a"), varNamed(g, "b")),
                "g's own copy is the same reference");
        assertTrue(eq.sameReference(h.qualifiedName(), varNamed(h, "a"), varNamed(h, "b")),
                "h's own copy is the same reference");
    }

    // ---------------------------------------------------------------
    // 4. an unknown variable answers false rather than throwing
    // ---------------------------------------------------------------
    @Test
    @DisplayName("R268-4: an unknown variable is its own singleton class")
    void unknownVariableAnswersFalse() {
        String src = "void f(int *a) {\n"
                   + "    *a = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar a = varNamed(fn, "a");
        TacOperand.TacVar ghost = new TacOperand.TacVar("ghost", 0, (io.github.maijunsec.fathom.tac.ir.TacType) null);
        CopyEquivalence eq = CopyEquivalence.of(List.of(fn));
        assertFalse(eq.sameReference(fn.qualifiedName(), a, ghost),
                "a variable the analysis never saw is not the same reference");
        assertFalse(eq.sameReference(fn.qualifiedName(), a, null),
                "a null variable answers false");
    }

    // ---------------------------------------------------------------
    // 5. the class of a name contains the name itself
    // ---------------------------------------------------------------
    @Test
    @DisplayName("R268-5: the equivalence class contains the seed")
    void classContainsTheSeed() {
        String src = "void f(int *a) {\n"
                   + "    int *b = a;\n"
                   + "    int *c = b;\n"
                   + "    *c = 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacOperand.TacVar c = varNamed(fn, "c");
        assertNotNull(c);
        CopyEquivalence eq = CopyEquivalence.of(List.of(fn));
        var cls = eq.classOf(fn.qualifiedName(), c);
        assertTrue(cls.contains(c), "the class contains the seed");
        assertTrue(cls.stream().anyMatch(v -> v.name().equals("a")),
                "the transitive copy a <- b <- c reaches a: " + cls);
        assertTrue(cls.stream().anyMatch(v -> v.name().equals("b")),
                "the transitive copy a <- b <- c reaches b: " + cls);
    }

    // ---------------------------------------------------------------
    // 6. checker: the checker's verdict on the alias case
    // ---------------------------------------------------------------

    private static int nullPtrFindings(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(program(src), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(NullPtrDereferenceChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            String id = f.ruleId();
            if (id != null && (id.contains("476") || id.contains("NullPtr"))) n++;
        }
        return n;
    }

    @Test
    @DisplayName("R268-6: a null check on the copied-from name silences the copy")
    void nullCheckOnTheOriginalSilencesTheCopy() {
        String src = "void f() {\n"
                   + "    int *p = 0;\n"
                   + "    int *q = p;\n"
                   + "    if (p != 0) {\n"
                   + "        *q = 1;\n"
                   + "    }\n"
                   + "}\n";
        assertEquals(0, nullPtrFindings(src),
                "the guard is on `p` and `q` is a copy of `p`, so `*q` is safe");
    }

    @Test
    @DisplayName("R268-7: a dereference with no check at all is still reported")
    void uncheckedDereferenceStillReported() {
        String src = "void f() {\n"
                   + "    int *p = 0;\n"
                   + "    int *q = p;\n"
                   + "    *q = 1;\n"
                   + "}\n";
        assertTrue(nullPtrFindings(src) >= 1,
                "no guard anywhere, so the dereference is still a finding");
    }

    @Test
    @DisplayName("R268-8: the copy does not inherit a check from an unrelated name")
    void copyDoesNotInheritAnUnrelatedCheck() {
        String src = "void f() {\n"
                   + "    int *p = 0;\n"
                   + "    int *c = 0;\n"
                   + "    int *q = p;\n"
                   + "    if (c != 0) {\n"
                   + "        *q = 1;\n"
                   + "    }\n"
                   + "}\n";
        assertTrue(nullPtrFindings(src) >= 1,
                "the guard is on `c`, which is not a copy of `p`");
    }

    @Test
    @DisplayName("R268-9: the member access through a copy is covered too")
    void memberAccessThroughACopyIsCovered() {
        String src = "struct S { int x; };\n"
                   + "void f() {\n"
                   + "    struct S *p = 0;\n"
                   + "    struct S *q = p;\n"
                   + "    if (p != 0) {\n"
                   + "        q->x = 1;\n"
                   + "    }\n"
                   + "}\n";
        assertEquals(0, nullPtrFindings(src),
                "the guard is on `p` and `q` is a copy of `p`, so `q->x` is safe");
    }

    @Test
    @DisplayName("R268-10: a member access with no check at all is still reported")
    void memberAccessWithoutACheckIsStillReported() {
        String src = "struct S { int x; };\n"
                   + "void f() {\n"
                   + "    struct S *p = 0;\n"
                   + "    p->x = 1;\n"
                   + "}\n";
        assertTrue(nullPtrFindings(src) >= 1,
                "no guard anywhere, so the member access is still a finding");
    }
}
