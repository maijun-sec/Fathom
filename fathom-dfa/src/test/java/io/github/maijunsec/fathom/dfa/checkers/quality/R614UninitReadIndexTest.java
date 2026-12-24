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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;

/**
 * R614: the uninitialised-read analysis was rewritten from
 * "scan the whole function body for every question, then recurse
 * through the definition chain" into "build one index per function,
 * resolve it with a breadth-first search, answer every question in
 * O(1)".
 *
 * <p>The rewrite had to preserve every verdict, because the
 * uninitialised-read checker feeds the CWE-457 rule and the user
 * treats both false positives and false negatives as costly. This
 * test pins that:</p>
 *
 * <ol>
 *   <li><b>Equivalence.</b> {@link ReferenceOracle} is a verbatim
 *       transcription of the pre-R614 algorithm. The two
 *       implementations must agree on every variable of every
 *       synthetic function &mdash; including the shapes that made
 *       the old code expensive (self-referential assignments, merge
 *       cycles) and the shapes that decide the depth cap (chains of
 *       exactly 10, 11 and 12 hops).</li>
 *   <li><b>Cost.</b> A function with a few thousand instructions and
 *       a loop must be answered in milliseconds. Pre-R614 the same
 *       function did not finish in five minutes: the end-to-end scan
 *       of zlib burned 330 s of CPU and produced an empty report.</li>
 * </ol>
 */
class R614UninitReadIndexTest {

    // ──────────────── helpers ────────────────

    private static final TacType INT = new TacType.Primitive(
            TacType.PrimitiveKind.INT, 4);
    private static final TacType PTR = new TacType.Pointer(INT);

    private static TacOperand.TacVar var(String name) {
        return new TacOperand.TacVar(name, 0, PTR);
    }

    private static TacOperand constInt(int v) {
        return new TacOperand.TacConst(v, INT);
    }

    private static TacOperand uninit() {
        return new TacOperand.TacConst(TacOperand.TacConst.UNINIT, PTR);
    }

    private static TacFunction fn(String name, TacBasicBlock... blocks) {
        TacFunction f = new TacFunction(name, INT, List.of());
        for (TacBasicBlock b : blocks) {
            f.addBlock(b);
        }
        return f;
    }

    private static TacBasicBlock block(String label, TacInstruction... ins) {
        TacBasicBlock b = new TacBasicBlock(label);
        for (TacInstruction i : ins) {
            b.appendInstruction(i);
        }
        return b;
    }

    private static TacInstruction.Phi.Incoming in(String label,
                                                  TacOperand src) {
        return new TacInstruction.Phi.Incoming(label, src);
    }

    /** Every variable name mentioned anywhere in the function. */
    private static Set<String> allVarNames(TacFunction fn) {
        Set<String> names = new HashSet<>();
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                collect(ins, names);
            }
        }
        return names;
    }

    private static void collect(TacOperand op, Set<String> names) {
        if (op instanceof TacOperand.TacVar v) {
            names.add(v.name());
        }
    }

    private static void collect(TacInstruction ins, Set<String> names) {
        if (ins instanceof TacInstruction.Assign a) {
            collect(a.target(), names);
            collect(a.source(), names);
        } else if (ins instanceof TacInstruction.Cast c) {
            collect(c.target(), names);
            collect(c.source(), names);
        } else if (ins instanceof TacInstruction.Alloca a) {
            names.add(a.target().name());
        } else if (ins instanceof TacInstruction.Store s) {
            collect(s.address(), names);
            collect(s.value(), names);
        } else if (ins instanceof TacInstruction.Call c) {
            if (c.target() != null) collect(c.target(), names);
            collect(c.function(), names);
            c.arguments().forEach(a -> collect(a, names));
        } else if (ins instanceof TacInstruction.Phi p) {
            collect(p.target(), names);
            p.incoming().forEach(i -> collect(i.source(), names));
        } else if (ins instanceof TacInstruction.LoopPhi p) {
            collect(p.target(), names);
            p.incoming().forEach(i -> collect(i.source(), names));
        } else if (ins instanceof TacInstruction.Load l) {
            collect(l.target(), names);
            collect(l.address(), names);
        }
    }

    // ──────────────── the synthetic corpus ────────────────

    /**
     * The battery of synthetic functions. Every entry is a shape that
     * the pre-R614 implementation had to get right; between them they
     * cover each base case, each derivation edge, the depth cap
     * boundary, and the cyclic shapes.
     */
    private static List<TacFunction> corpus() {
        List<TacFunction> out = new ArrayList<>();

        // 1. A local that is never written: uninitialised.
        out.add(fn("neverWritten",
                block("entry",
                        new TacInstruction.Alloca(var("p"), PTR, "p", 8, false),
                        new TacInstruction.Call(null,
                                new TacOperand.TacConst("use", INT), List.of(var("p"))))));

        // 2. An explicit store initialises the variable.
        out.add(fn("stored",
                block("entry",
                        new TacInstruction.Alloca(var("p"), PTR, "p", 8, false),
                        new TacInstruction.Store(var("p"), constInt(1)))));

        // 3. malloc initialises the variable.
        out.add(fn("malloced",
                block("entry",
                        new TacInstruction.Call(var("p"),
                                new TacOperand.TacConst("malloc", INT), List.of(constInt(8))))));

        // 4. A constant assignment initialises the variable.
        out.add(fn("constAssigned",
                block("entry",
                        new TacInstruction.Assign(var("p"), constInt(7)))));

        // 5. A cast of a constant initialises the variable.
        out.add(fn("constCast",
                block("entry",
                        new TacInstruction.Cast(var("p"), PTR, constInt(7)))));

        // 6. A cast of the UNINIT sentinel does NOT initialise.
        out.add(fn("uninitCast",
                block("entry",
                        new TacInstruction.Cast(var("p"), PTR, uninit()))));

        // 7. An assignment of the UNINIT sentinel does not initialise,
        //    and it beats a bare stack slot.
        out.add(fn("allocaAndSentinel",
                block("entry",
                        new TacInstruction.Alloca(var("p"), PTR, "p", 8, false),
                        new TacInstruction.Assign(var("p"), uninit()))));

        // 8. A stack slot alone counts as initialised.
        out.add(fn("allocaOnly",
                block("entry",
                        new TacInstruction.Alloca(var("p"), PTR, "p", 8, false))));

        // 9. A self-referential assignment: the chain loops on itself.
        //    This is the shape that made the old recursion walk the
        //    same name over and over.
        out.add(fn("selfReferential",
                block("entry",
                        new TacInstruction.Assign(var("p"), var("p")),
                        new TacInstruction.Assign(var("p"), var("p")))));

        // 10. A merge whose incoming value is initialised.
        out.add(fn("mergeInitialised",
                block("entry",
                        new TacInstruction.Assign(var("a"), constInt(1)),
                        new TacInstruction.Phi(var("p"),
                                List.of(in("entry", var("a")), in("entry", var("b")))))));

        // 11. A merge whose incoming values are all uninitialised.
        out.add(fn("mergeUninitialised",
                block("entry",
                        new TacInstruction.Phi(var("p"),
                                List.of(in("entry", var("a")), in("entry", var("b")))))));

        // 12. A loop merge that feeds itself: a genuine cycle.
        out.add(fn("loopCycle",
                block("entry",
                        new TacInstruction.LoopPhi(var("p"), "loop",
                                List.of(in("entry", var("p")), in("loop", var("p")))))));

        // 13. A loop merge that also receives an initialised value.
        out.add(fn("loopCycleWithBase",
                block("entry",
                        new TacInstruction.Assign(var("a"), constInt(1)),
                        new TacInstruction.LoopPhi(var("p"), "loop",
                                List.of(in("entry", var("a")), in("loop", var("p")))))));

        // 14/15/16. Definition chains of exactly 10, 11 and 12 hops.
        //     The depth cap of 10 makes the last two uninitialised.
        out.add(chain("chain10", 10));
        out.add(chain("chain11", 11));
        out.add(chain("chain12", 12));

        // 17. A chain that ends in a store rather than a constant.
        out.add(fn("chainToStore",
                block("entry",
                        new TacInstruction.Alloca(var("v0"), PTR, "v0", 8, false),
                        new TacInstruction.Store(var("v0"), constInt(1)),
                        new TacInstruction.Assign(var("v1"), var("v0")),
                        new TacInstruction.Assign(var("v2"), var("v1")),
                        new TacInstruction.Assign(var("v3"), var("v2")))));

        // 18. Two variables deriving from the same source.
        out.add(fn("twoSources",
                block("entry",
                        new TacInstruction.Assign(var("a"), constInt(1)),
                        new TacInstruction.Assign(var("b"), var("a")),
                        new TacInstruction.Assign(var("c"), var("a")))));

        // 19. A cast chain: a derives from b derives from c.
        out.add(fn("castChain",
                block("entry",
                        new TacInstruction.Cast(var("c"), PTR, constInt(1)),
                        new TacInstruction.Cast(var("b"), PTR, var("c")),
                        new TacInstruction.Assign(var("a"), var("b")))));

        // 20. An output-buffer source initialises its destination.
        out.add(fn("freadTarget",
                block("entry",
                        new TacInstruction.Call(var("p"),
                                new TacOperand.TacConst("fread", INT),
                                List.of(var("p"), var("sz"), var("nm"), var("fp"))))));

        // 21/22. Merge chains of five and six hops. A merge edge costs
        //     two depth units in the pre-R614 accounting (the old
        //     recursion reached the incoming value through two nested
        //     "depth + 1" steps), so five merges still reach the base
        //     case within the budget of ten and six do not. A rewrite
        //     that counted merges as one hop would disagree here.
        out.add(mergeChain("mergeChain5", 5));
        out.add(mergeChain("mergeChain6", 6));

        return out;
    }

    /**
     * A chain of {@code hops} merges over a constant base:
     * {@code v0 = 1; v1 = phi(v0); v2 = phi(v1); ...}.
     */
    private static TacFunction mergeChain(String name, int hops) {
        List<TacInstruction> ins = new ArrayList<>();
        ins.add(new TacInstruction.Assign(var("v0"), constInt(1)));
        for (int i = 1; i <= hops; i++) {
            ins.add(new TacInstruction.Phi(var("v" + i),
                    List.of(in("entry", var("v" + (i - 1))))));
        }
        return fn(name, block("entry", ins.toArray(new TacInstruction[0])));
    }

    /** A chain {@code v(n) = v(n-1)} whose base is a constant. */
    private static TacFunction chain(String name, int hops) {
        List<TacInstruction> ins = new ArrayList<>();
        ins.add(new TacInstruction.Assign(var("v0"), constInt(1)));
        for (int i = 1; i <= hops; i++) {
            ins.add(new TacInstruction.Assign(var("v" + i), var("v" + (i - 1))));
        }
        return fn(name, block("entry", ins.toArray(new TacInstruction[0])));
    }

    // ──────────────── the tests ────────────────

    @Test
    void indexAgreesWithThePreR614AlgorithmOnEveryVariable() {
        int checked = 0;
        for (TacFunction f : corpus()) {
            ReferenceOracle oracle = new ReferenceOracle(f);
            Set<String> newInitialised =
                    UninitializedReadChecker.initialisedNamesForTest(f);
            for (String name : allVarNames(f)) {
                TacOperand.TacVar v = new TacOperand.TacVar(name, 0, PTR);
                boolean oldUninitialised = oracle.hasNoPriorInit(v, 0);
                boolean newIsInitialised = newInitialised.contains(name);
                assertEquals(!oldUninitialised, newIsInitialised,
                        "verdict mismatch for '" + name + "' in " + f.name()
                        + ": pre-R614 says initialised=" + !oldUninitialised
                        + ", R614 says initialised=" + newIsInitialised);
                checked++;
            }
        }
        assertTrue(checked > 50,
                "the equivalence battery must cover more than 50 variables, got " + checked);
    }

    @Test
    void depthCapBoundaryIsPreserved() {
        // A chain of exactly MAX_INIT_CHAIN_DEPTH hops is initialised;
        // one hop more is not. This is the pre-R614 depth cap, and the
        // shortest-path rewrite reproduces it by capping the distance.
        TacFunction ten = chain("chain10", 10);
        TacFunction eleven = chain("chain11", 11);
        assertTrue(UninitializedReadChecker.initialisedNamesForTest(ten).contains("v10"),
                "a 10-hop chain must still count as initialised");
        assertFalse(UninitializedReadChecker.initialisedNamesForTest(eleven).contains("v11"),
                "an 11-hop chain must still count as uninitialised");
    }

    @Test
    void mergeEdgesCostTwoDepthUnits() {
        // The pre-R614 recursion reached a merge's incoming value
        // through two nested "depth + 1" steps, so a merge edge cost
        // two depth units, not one. Five merges therefore still reach
        // the base case within the budget of ten; six do not.
        TacFunction five = mergeChain("mergeChain5", 5);
        TacFunction six = mergeChain("mergeChain6", 6);
        assertTrue(UninitializedReadChecker.initialisedNamesForTest(five).contains("v5"),
                "five merges must still count as initialised");
        assertFalse(UninitializedReadChecker.initialisedNamesForTest(six).contains("v6"),
                "six merges must count as uninitialised");
    }

    @Test
    void cyclicDefinitionChainTerminates() {
        TacFunction f = fn("loopCycle",
                block("entry",
                        new TacInstruction.LoopPhi(var("p"), "loop",
                                List.of(in("entry", var("p")), in("loop", var("p"))))));
        long start = System.nanoTime();
        Set<String> initialised = UninitializedReadChecker.initialisedNamesForTest(f);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertFalse(initialised.contains("p"), "a cycle with no base case is uninitialised");
        assertTrue(elapsedMs < 1_000,
                "resolving a cyclic chain must be instant, took " + elapsedMs + " ms");
    }

    @Test
    void largeFunctionWithALoopIsAnsweredInMilliseconds() {
        // 4000 instructions, a self-referential update on every one of
        // them, and a loop merge that feeds itself. Pre-R614 this
        // function was the reason a zlib scan never finished.
        final int n = 4000;
        List<TacInstruction> ins = new ArrayList<>();
        ins.add(new TacInstruction.LoopPhi(var("acc"), "loop",
                List.of(in("entry", var("acc")), in("loop", var("acc")))));
        for (int i = 0; i < n; i++) {
            ins.add(new TacInstruction.Assign(var("v" + i), var("v" + i)));
        }
        TacFunction f = fn("big", block("entry", ins.toArray(new TacInstruction[0])));

        long start = System.nanoTime();
        Set<String> initialised = UninitializedReadChecker.initialisedNamesForTest(f);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertEquals(0, initialised.size(),
                "no variable in this function is initialised");
        assertTrue(elapsedMs < 5_000,
                "a " + n + "-instruction function must be answered in "
                + "milliseconds, took " + elapsedMs + " ms");
    }

    // ──────────────── the reference implementation ────────────────

    /**
     * A verbatim transcription of the pre-R614 implementation, kept
     * here as the oracle the rewrite is checked against. It scans the
     * whole function body for every question and recurses through the
     * definition chain with a depth cap of 10.
     */
    static final class ReferenceOracle {

        private final TacFunction fn;

        ReferenceOracle(TacFunction fn) {
            this.fn = fn;
        }

        /**
         * Cache of the answers, keyed by (variable name, depth).
         *
         * <p>The pre-R614 function was pure in those two arguments, so
         * caching changes no verdict &mdash; it only makes the
         * reference usable on real code. The differential probe runs it
         * over every variable of every function of zlib, and without
         * the cache the whole thing takes longer than the analysis it
         * is checking.</p>
         */
        private final java.util.Map<String, Boolean> memo = new java.util.HashMap<>();

        boolean hasNoPriorInit(TacOperand.TacVar v, int depth) {
            String key = v.name() + "@" + depth;
            Boolean cached = memo.get(key);
            if (cached != null) return cached;
            boolean answer = computeHasNoPriorInit(v, depth);
            memo.put(key, answer);
            return answer;
        }

        private boolean computeHasNoPriorInit(TacOperand.TacVar v, int depth) {
            final int MAX_DEPTH = 10;
            if (depth > MAX_DEPTH) {
                return true; // chain too long — treat as uninit
            }
            Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
            boolean sawUninitSentinel = false;
            boolean sawAllocaWithoutStore = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Store st) {
                        if (st.address() instanceof TacOperand.TacVar sv
                                && sv.name().equals(v.name())) {
                            return false; // explicit Store -> initialised
                        }
                    }
                    if (ins instanceof TacInstruction.Alloca a) {
                        TacOperand.TacVar allocaDst = a.target();
                        if (allocaDst.name().equals(v.name())) {
                            sawAllocaWithoutStore = true;
                        }
                    }
                    if (ins instanceof TacInstruction.Call c) {
                        if (c.target() instanceof TacOperand.TacVar dst
                                && dst.name().equals(v.name())) {
                            String calleeName = calleeNameOf(c.function());
                            if (calleeName != null && matchesAnyPrefix(calleeName, alloc)) {
                                return false; // malloc/calloc/realloc -> initialised
                            }
                            if (isOutputBufferSource(calleeName)) {
                                return false; // fread/fgets/recv/read -> initialised
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.Cast ca) {
                        if (ca.target() instanceof TacOperand.TacVar castDst
                                && castDst.name().equals(v.name())
                                && ca.source() instanceof TacOperand.TacVar castSrc
                                && !hasNoPriorInit(castSrc, depth + 1)) {
                            return false;
                        }
                        if (ca.target() instanceof TacOperand.TacVar castDst
                                && castDst.name().equals(v.name())
                                && ca.source() instanceof TacOperand.TacConst tc
                                && tc.value() != TacOperand.TacConst.UNINIT) {
                            return false;
                        }
                    }
                    if (ins instanceof TacInstruction.Assign asg) {
                        if (asg.target() instanceof TacOperand.TacVar asgDst
                                && asgDst.name().equals(v.name())
                                && asg.source() instanceof TacOperand.TacConst tc
                                && tc.value() == TacOperand.TacConst.UNINIT) {
                            sawUninitSentinel = true;
                            continue;
                        }
                        if (asg.target() instanceof TacOperand.TacVar asgDst
                                && asgDst.name().equals(v.name())
                                && asg.source() instanceof TacOperand.TacConst tc
                                && tc.value() != TacOperand.TacConst.UNINIT) {
                            return false;
                        }
                        if (asg.target() instanceof TacOperand.TacVar asgDst
                                && asgDst.name().equals(v.name())
                                && asg.source() instanceof TacOperand.TacVar asgSrc
                                && !hasNoPriorInit(asgSrc, depth + 1)) {
                            return false;
                        }
                    }
                    if (ins instanceof TacInstruction.Phi ph) {
                        if (ph.target() instanceof TacOperand.TacVar phiDst
                                && phiDst.name().equals(v.name())
                                && anyIncomingInitialised(ph.incoming(), depth + 1)) {
                            return false;
                        }
                    }
                    if (ins instanceof TacInstruction.LoopPhi lp) {
                        if (lp.target() instanceof TacOperand.TacVar lpDst
                                && lpDst.name().equals(v.name())
                                && anyIncomingInitialised(lp.incoming(), depth + 1)) {
                            return false;
                        }
                    }
                }
            }
            if (sawUninitSentinel) return true;
            if (sawAllocaWithoutStore) return false;
            return true;
        }

        boolean anyIncomingInitialised(List<TacInstruction.Phi.Incoming> incoming,
                                       int depth) {
            if (incoming == null) return false;
            for (TacInstruction.Phi.Incoming inc : incoming) {
                if (inc.source() instanceof TacOperand.TacVar src
                        && !hasNoPriorInit(src, depth + 1)) {
                    return true;
                }
            }
            return false;
        }

        private static String calleeNameOf(TacOperand calleeOp) {
            if (calleeOp instanceof TacOperand.TacConst cn
                    && cn.value() instanceof String s) {
                return s;
            }
            if (calleeOp instanceof TacOperand.TacVar tv) {
                String name = tv.name();
                int idx = name.lastIndexOf('_');
                if (idx > 0) {
                    String tail = name.substring(idx + 1);
                    if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                        return name.substring(0, idx);
                    }
                }
                return name;
            }
            return null;
        }

        private static boolean matchesAnyPrefix(String name, Set<String> family) {
            if (name == null || family == null) return false;
            for (String prefix : family) {
                if (name.equals(prefix) || name.startsWith(prefix + "_")) return true;
            }
            return false;
        }

        private static boolean isOutputBufferSource(String calleeName) {
            if (calleeName == null) return false;
            return calleeName.equals("fread")
                    || calleeName.equals("fgets")
                    || calleeName.equals("recv")
                    || calleeName.equals("read")
                    || calleeName.equals("scanf")
                    || calleeName.equals("sscanf")
                    || calleeName.equals("fscanf")
                    || calleeName.equals("recvfrom")
                    || calleeName.equals("recvmsg")
                    || calleeName.equals("readv")
                    || calleeName.startsWith("recv_")
                    || calleeName.startsWith("read_")
                    || calleeName.startsWith("WSARecv");
        }
    }
}
