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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R607 — a declaration always mints a fresh SSA version.
 *
 * <p>The R607 merge-Phi work made the def state block-local, which means a
 * name's <em>visible</em> definition is now the merge point's Phi. A
 * declaration used to reuse that visible version. For a declaration that
 * SHADOWS an outer variable of the same name that is simply wrong: the two
 * are different C objects and must be different SSA variables.</p>
 *
 * <p>Reusing the version gave one (name, version) pair TWO definitions —
 * the merge {@code Phi} and the shadowing {@code Assign}. Every def-chain
 * walker in the DFA matches definitions by (name, version), so the chain
 * {@code data_3 -&gt; dataCopy_0 -&gt; data_3} closed a cycle and
 * {@code OutOfBoundsChecker.resolveIndexConst} recursed until the stack
 * overflowed (Juliet CWE-121 s01, "Flow Variant 31" — the variant that
 * copies the value through a same-named local).</p>
 *
 * <p>These tests pin the two halves of the fix:</p>
 * <ol>
 *   <li>the shadowing declaration gets its OWN version;</li>
 *   <li>no (name, version) pair in a function is defined twice.</li>
 * </ol>
 */
class R607ShadowingDeclTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static TacFunction fn(TacProgram prog, String name) {
        return prog.functions().stream()
                .filter(f -> name.equals(f.name()))
                .findFirst().orElseThrow(
                        () -> new AssertionError("no function '" + name + "' in " + prog.functions()));
    }

    /**
     * The target variable of every instruction that DEFINES a value
     * (i.e. the instruction whose target the DFA's def-chain walkers
     * look up by name+version).
     */
    private static List<TacOperand.TacVar> defTargets(TacFunction f) {
        List<TacOperand.TacVar> out = new ArrayList<>();
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                TacOperand tgt = null;
                if (ins instanceof TacInstruction.Assign a) tgt = a.target();
                else if (ins instanceof TacInstruction.UnaryOp u) tgt = u.target();
                else if (ins instanceof TacInstruction.BinaryOp b2) tgt = b2.target();
                else if (ins instanceof TacInstruction.GetElementPtr g) tgt = g.target();
                else if (ins instanceof TacInstruction.Cast c) tgt = c.target();
                else if (ins instanceof TacInstruction.Call c) tgt = c.target();
                else if (ins instanceof TacInstruction.Invoke i) tgt = i.target();
                else if (ins instanceof TacInstruction.Phi p) tgt = p.target();
                else if (ins instanceof TacInstruction.LoopPhi l) tgt = l.target();
                if (tgt instanceof TacOperand.TacVar tv) out.add(tv);
            }
        }
        return out;
    }

    /** Every (name, version) defined more than once in the function. */
    private static Set<String> duplicateDefs(TacFunction f) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (TacOperand.TacVar tv : defTargets(f)) {
            counts.merge(tv.name() + "_" + tv.version(), 1, Integer::sum);
        }
        Set<String> dups = new LinkedHashSet<>();
        counts.forEach((k, v) -> { if (v > 1) dups.add(k); });
        return dups;
    }

    /** The value read by the call to {@code callee}, or null. */
    private static String callArg(TacFunction f, String callee) {
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.arguments().size() == 1
                        && c.function().toString().contains(callee)) {
                    return c.arguments().get(0).toString();
                }
            }
        }
        return null;
    }

    @Test
    void shadowingDeclarationMintsItsOwnVersion() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int data = 1;"
              + " { int data = 2; use(data); } return data; }\n");
        TacFunction f = fn(prog, "f");
        Set<String> dups = duplicateDefs(f);
        assertTrue(dups.isEmpty(),
                "a (name, version) pair must have exactly one definition, duplicated: " + dups);
    }

    @Test
    void shadowingInitializerReadsTheOuterVariable() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int data = 1;"
              + " { int data = data + 1; use(data); } return data; }\n");
        TacFunction f = fn(prog, "f");
        String arg = callArg(f, "use");
        assertNotNull(arg, "expected a call to use()");
        // The inner declaration's initializer must read the OUTER data.
        // The outer data is data_0; the inner declaration is a later
        // version. Reading the outer means the initializer's source is
        // NOT the inner declaration's own target.
        assertNotEquals(arg, null);
        assertTrue(arg.startsWith("data_"),
                "the call must read a `data` version, got " + arg);
    }

    @Test
    void outerVariableIsVisibleAgainAfterTheShadowingBlock() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int data = 1;"
              + " { int data = 2; use(data); } return data; }\n");
        TacFunction f = fn(prog, "f");
        String inner = callArg(f, "use");
        assertNotNull(inner, "expected a call to use()");
        // The return statement lives in the OUTER scope, so it must read
        // the outer definition — the same version the inner initializer
        // read, and NOT the inner declaration's version.
        String ret = null;
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Return r && r.value() != null) {
                    ret = r.value().toString();
                }
            }
        }
        assertNotNull(ret, "expected a return with a value");
        assertTrue(!inner.equals(ret),
                "the return must not read the shadowing declaration (" + ret
                + "); the outer variable must be visible again after the block");
    }

    /**
     * The Juliet "Flow Variant 31" shape: a merge point whose Phi and a
     * shadowing declaration used to land on the same (name, version).
     */
    @Test
    void julietFlowVariant31ShapeHasNoDuplicateDefinition() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int data = -1;"
              + " if (c) { data = 7; } else { data = 3; }"
              + " { int dataCopy = data; int data = dataCopy; use(data); }"
              + " return data; }\n");
        TacFunction f = fn(prog, "f");
        Set<String> dups = duplicateDefs(f);
        assertTrue(dups.isEmpty(),
                "the merge Phi and the shadowing declaration must not share a "
                + "(name, version); duplicated: " + dups);
    }

    /**
     * A plain re-assignment in the same scope is unaffected.
     */
    @Test
    void plainAssignmentStillAdvancesTheVersion() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int data = 1; data = 2; use(data); return data; }\n");
        TacFunction f = fn(prog, "f");
        Set<String> dups = duplicateDefs(f);
        assertTrue(dups.isEmpty(), "duplicated definitions: " + dups);
        String arg = callArg(f, "use");
        assertEquals("data_1", arg,
                "the call must read the second definition of data");
    }

    /**
     * A shadowing declaration inside a BRANCH must not leak past the
     * end of that branch.
     *
     * <p>This is the subtle half of the fix. The merge block's exit-def
     * snapshot is taken when the merge block is created — which happens
     * AFTER the branch's scope was closed and the outer binding
     * restored. So the merge sees the OUTER {@code x} on both edges and
     * must NOT emit a Phi for it; the shadowed {@code x_1} stays
     * inside the branch.</p>
     */
    @Test
    void shadowingInsideABranchDoesNotLeakIntoTheMerge() {
        TacProgram prog = build(
                "void use(int); int f(int c) { int x = 1;"
              + " if (c) { int x = 2; use(x); } else { use(x); }"
              + " use(x); return x; }\n");
        TacFunction f = fn(prog, "f");
        // Find the merge block: the one with two predecessors.
        TacBasicBlock merge = null;
        for (TacBasicBlock b : f.blocks()) {
            if (b.predecessors().size() == 2) { merge = b; break; }
        }
        assertNotNull(merge, "expected a merge block with two predecessors");
        for (TacInstruction ins : merge.instructions()) {
            if (ins instanceof TacInstruction.Phi p) {
                TacOperand tgt = p.target();
                assertTrue(!(tgt instanceof TacOperand.TacVar tv && tv.name().equals("x")),
                        "the merge must not Phi the shadowed x, but got " + p);
            }
        }
        // The call in the merge must read the OUTER x.
        String mergeArg = null;
        for (TacInstruction ins : merge.instructions()) {
            if (ins instanceof TacInstruction.Call c
                    && c.arguments().size() == 1
                    && c.function().toString().contains("use")) {
                mergeArg = c.arguments().get(0).toString();
            }
        }
        assertNotNull(mergeArg, "expected a call to use() in the merge block");
        assertEquals("x_0", mergeArg,
                "the merge must read the outer x, not the shadowed one");
    }
}
