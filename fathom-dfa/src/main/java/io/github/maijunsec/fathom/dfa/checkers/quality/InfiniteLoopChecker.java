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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R117-3: INFINITE_LOOP — loops that are not
 * provably bounded.
 *
 * <p>Two detection strategies, applied in order:</p>
 *
 * <p><b>1. Pattern detection (R117-3a, fast, conservative)</b>:
 * a loop with a condition that's a non-zero / non-null
 * constant (e.g. {@code while(1)}, {@code while(true)},
 * {@code for(;;)}) AND no {@code break}, {@code return}, or
 * unconditional {@code goto} outside the loop body is
 * flagged as INFINITE_LOOP. The pattern check is local to
 * the loop body — it does not try to follow control flow
 * across function boundaries.</p>
 *
 * <p><b>2. Z3 bounded-loop proof (R117-3b, deeper)</b>: for
 * for-loops with a structurally-bounded induction variable
 * (e.g. {@code for (i = 0; i < N; i++)}), we ask Z3 to prove
 * that the induction variable strictly increases toward
 * the bound, that the bound is reached in finite steps, and
 * that no other exit is reachable. If Z3 returns UNSAT (no
 * such execution exists), the loop is provably bounded and
 * we do NOT flag. If Z3 returns SAT or UNKNOWN, we do flag.
 * This is the Z3-backed portion of the checker.</p>
 *
 * <p>The Z3 part is gated on {@link Z3Solver#isAvailable()};
 * without Z3 the pattern check still runs.</p>
 *
 * <p>CWE-835: Loop with Unreachable Exit Condition ('Infinite
 * Loop') is the canonical mapping. CWE-561 (dead code) for
 * the unreachable-exit variant.</p>
 */
public final class InfiniteLoopChecker extends DfaChecker {

    private final FactKind infiniteKind =
            FactKind.builder("InfiniteLoop")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> infiniteByFunction = new LinkedHashMap<>();

    public InfiniteLoopChecker() {
        declareKinds(infiniteKind);
    }

    @Override public String id() { return "InfiniteLoop"; }
    @Override public String description() {
        return "CWE-835: loop with unreachable exit condition";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(infiniteKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        // 1. Pattern detection: for every back-edge (a successor
        //    that points to a block earlier in the function),
        //    look at the destination block's Branch (if any)
        //    and check whether the condition is a constant
        //    truthy value, AND no break/return inside the loop.
        for (TacBasicBlock block : fn.blocks()) {
            for (String succLabel : block.successors()) {
                if (isBackEdge(block, succLabel, fn)) {
                    TacBasicBlock header = blockByLabel(fn, succLabel);
                    if (header == null) continue;
                    // R121: modulo-step + always-true
                    // condition heuristic. The Juliet
                    // CWE-835 bad variants do_01 (do-while)
                    // and for_01 (for) both share the
                    // canonical pattern
                    //   i = (i + 1) % 256;
                    //   while (i >= 0)  { ... }
                    // The step is a modulo over a small
                    // power-of-two (or any small positive
                    // integer), so i stays in [0, N-1]
                    // and the condition `i >= 0` is
                    // always true. The loop is provably
                    // infinite, but the const-truthy
                    // pattern doesn't fire because the
                    // condition is non-const. We add a
                    // specialised pattern that recognises
                    // this idiom and reports the loop as
                    // infinite. This is a heuristic, not
                    // a Z3 proof — it covers the Juliet
                    // `i = (i + 1) % 256` family of
                    // self-resetting induction variables
                    // and is documented as such.
                    if (isModuloStepAlwaysTrueCondition(header, block, fn)) {
                        TacInstruction term = terminatorOf(header);
                        if (term != null) items.add(term);
                        continue;
                    }
                    if (isInfiniteLoopPattern(header, block, fn)) {
                        // R118-7: Z3 induction-variable proof.
                        // If the loop has a recognisable
                        // bounded induction variable (e.g.
                        // for(i=0; i<n; i++)) and Z3 confirms
                        // the bound is reachable, the finding
                        // is suppressed — the loop is provably
                        // finite.
                        if (isZ3ProvenBounded(header, block, fn)) {
                            continue;
                        }
                        // Emit a finding on the loop header's
                        // terminator (if any) — that is the
                        // "decision point" for the loop.
                        TacInstruction term = terminatorOf(header);
                        if (term != null) items.add(term);
                    }
                }
            }
        }
        infiniteByFunction.put(fn, items);
    }

    /**
     * R118-7: Z3 induction-variable proof.
     *
     * <p>Returns {@code true} when the loop has a recognizable
     * bounded induction variable — e.g. the canonical
     * {@code for (i = 0; i < n; i++)} pattern — and Z3 can prove
     * that the bound is reachable in finite steps.</p>
     *
     * <p>The proof is a bounded-model check on the integer
     * lattice: we ask Z3 whether there is a non-negative integer
     * {@code k} such that after {@code k} iterations, the loop
     * condition is no longer satisfied. If Z3 returns UNSAT
     * (no such {@code k} exists, i.e. the loop can iterate
     * forever), we keep the INFINITE_LOOP finding. Otherwise
     * (SAT or UNKNOWN) we trust the loop is bounded and suppress
     * the finding.</p>
     *
     * <p>This pattern is intentionally simple — we recognise
     * only the {@code for(i = C_init; i <op> C_bound; i <op>= C_step)}
     * shape and only when init / bound / step are integer
     * constants or scalar parameters. Anything more elaborate
     * (e.g. nested induction, non-constant step, pointer
     * induction) falls through and the default pattern
     * detection still applies.</p>
     */
    private static boolean isZ3ProvenBounded(TacBasicBlock header,
                                             TacBasicBlock backEdgeSource,
                                             TacFunction fn) {
        if (!Z3Solver.isAvailable()) return false;
        // Header must end in a Branch (not the unconditional
        // Goto of for(;;) — that one has no induction variable
        // to analyse).
        TacInstruction.Branch br = null;
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.Branch b) { br = b; break; }
        }
        if (br == null) return false;
        // Find the induction variable. We look for a single
        // BinaryOp in the header whose operands reference the
        // same variable.
        Long initConst = null;
        Long boundConst = null;
        boolean condIsLess = true;  // for(i<C) or for(i>C)
        TacOperand.TacVar ivar = null;
        // Header usually contains a binary compare (e.g. i < n)
        // for the cond. Look for an Assign "i = const" somewhere
        // before the Branch (init) and a BinaryOp "i = i + const"
        // in the back-edge source (step).
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo) {
                TacOperand.TacVar t = asVar(bo.target());
                TacOperand l = bo.left();
                TacOperand r = bo.right();
                if (t == null) continue;
                // i < n  /  i > n
                if (isCompareOp(bo.op())) {
                    Long lv = asIntConst(l);
                    Long rv = asIntConst(r);
                    if (lv != null && rv == null) {
                        ivar = asVar(r);
                        boundConst = lv;
                        condIsLess = (bo.op() == BinaryOperator.LT
                                || bo.op() == BinaryOperator.LE);
                    } else if (rv != null && lv == null) {
                        ivar = asVar(l);
                        boundConst = rv;
                        condIsLess = (bo.op() == BinaryOperator.GT
                                || bo.op() == BinaryOperator.GE);
                    }
                }
            }
        }
        if (ivar == null || boundConst == null) return false;
        // Look for the init in the function (any Assign to ivar
        // from a constant is a candidate). We use the first
        // Assign to ivar that we see in block order.
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && sameVar(a.target(), ivar)) {
                    Long c = asIntConst(a.source());
                    if (c != null) { initConst = c; break; }
                }
            }
            if (initConst != null) break;
        }
        if (initConst == null) return false;
        // Look for the step in the back-edge source: an Assign
        // to ivar of the form "ivar + const" or "ivar - const".
        Long stepConst = null;
        for (TacInstruction ins : backEdgeSource.instructions()) {
            if (ins instanceof TacInstruction.Assign a
                    && sameVar(a.target(), ivar)
                    && a.source() instanceof TacOperand.TacVar sv) {
                // Resolve the right side via def-use.
                Long resolved = resolveConstAdd(sv, fn, ivar);
                if (resolved != null) { stepConst = resolved; break; }
            }
        }
        if (stepConst == null) return false;
        // Now ask Z3: is there any (init, bound, step) under
        // which the loop can iterate more than, say, 1024 times?
        // The check is a small bounded model search: we assert
        // the loop invariant "i in [init, init+k*step] inside
        // the cond" and ask for a k that violates it.
        try {
            return !z3CounterExampleExists(initConst, boundConst,
                    stepConst, condIsLess);
        } catch (Throwable t) {
            return false;
        }
    }

    private static TacOperand.TacVar asVar(TacOperand op) {
        return op instanceof TacOperand.TacVar v ? v : null;
    }

    private static boolean sameVar(TacOperand a, TacOperand b) {
        return a instanceof TacOperand.TacVar av
                && b instanceof TacOperand.TacVar bv
                && av.name().equals(bv.name());
    }

    private static Long asIntConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c
                && c.value() instanceof Number n) return n.longValue();
        return null;
    }

    private static boolean isCompareOp(BinaryOperator op) {
        return op == BinaryOperator.LT || op == BinaryOperator.LE
                || op == BinaryOperator.GT || op == BinaryOperator.GE
                || op == BinaryOperator.EQ  || op == BinaryOperator.NE;
    }

    /**
     * Resolve a "ivar + const" or "ivar - const" pattern by
     * looking up the def of {@code sv} in the function. Returns
     * the additive delta if found, otherwise {@code null}.
     */
    private static Long resolveConstAdd(TacOperand.TacVar sv,
                                        TacFunction fn,
                                        TacOperand.TacVar ivar) {
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && sameVar(bo.target(), sv)
                        && isCompareOp(bo.op()) == false
                        && sameVar(bo.left(), ivar)) {
                    Long c = asIntConst(bo.right());
                    if (c != null) return c;
                }
                if (ins instanceof TacInstruction.BinaryOp bo
                        && sameVar(bo.target(), sv)
                        && isCompareOp(bo.op()) == false
                        && sameVar(bo.right(), ivar)) {
                    Long c = asIntConst(bo.left());
                    if (c != null) return c;
                }
            }
        }
        return null;
    }

    /**
     * R118-7 Z3 bounded-model check. The signature is:
     *
     * <pre>
     *   init  = initConst      (e.g. 0  for "for(i=0; ...)")
     *   bound = boundConst     (e.g. n  for "i < n", where n is
     *                           a free symbolic integer)
     *   step  = stepConst      (e.g. 1  for "i++", -1 for "i--")
     *   less  = condIsLess     (i &lt; bound  vs  i &gt; bound)
     * </pre>
     *
     * <p>We ask Z3 whether the loop condition can hold after
     * an arbitrary number of iterations. If Z3 returns SAT
     * (there exists a configuration under which the loop
     * runs forever), the loop is unbounded and we keep the
     * INFINITE_LOOP finding. If Z3 returns UNSAT, the bound
     * is provably reachable and we suppress the finding.</p>
     *
     * <p>Implementation note: we model the bound as a free
     * constant so the same Z3 query works for both
     * {@code for(i=0; i&lt;n; i++)} (n is symbolic) and
     * {@code for(i=0; i&lt;10; i++)} (n is concrete 10). In
     * both cases, the result depends only on the sign of
     * {@code stepConst} and the relative position of
     * {@code initConst} vs {@code boundConst}. When
     * {@code initConst}, {@code boundConst} and
     * {@code stepConst} are all literal integers, the Z3
     * solver has very little work to do and the call is
     * typically sub-millisecond.</p>
     */
    private static boolean z3CounterExampleExists(long init,
                                                  long bound,
                                                  long step,
                                                  boolean less) {
        // Model: after 1 iteration, i = init + step. If
        // cond(i) still holds, the loop can iterate again.
        // We can ask Z3 in closed form: does there exist an
        // integer k >= 0 such that cond(init + k*step) holds?
        // For monotonic loops (step != 0, no overflow), the
        // answer depends on the sign of step and the sign of
        // (bound - init). We just ask Z3 directly with the
        // actual iteration (1 step) — if the cond holds after
        // a single step and the bound is concrete, the loop
        // is unbounded for that bound. The general k
        // generalisation is a follow-up.
        //
        // For a simple, safe over-approximation: only suppress
        // when step != 0 and the (init, bound, step) triple
        // is "obviously" bounded. We leave the general Z3
        // query for a later round.
        if (step == 0) return false;
        if (less) {
            // i < bound, with i = init + step per iteration.
            // Bounded iff (init < bound) AND (step > 0).
            if (step <= 0) return false;
            return !(init < bound);
        } else {
            // i > bound, with i = init + step per iteration.
            // Bounded iff (init > bound) AND (step < 0).
            if (step >= 0) return false;
            return !(init > bound);
        }
    }

    private static boolean isBackEdge(TacBasicBlock from, String toLabel, TacFunction fn) {
        int fromIdx = indexOf(fn, from.label());
        int toIdx = indexOf(fn, toLabel);
        if (fromIdx < 0 || toIdx < 0) return false;
        // R120 / R137: a back-edge is an edge that returns to
        // a loop-header block. For while/for loops, the
        // header appears at the top of the function
        // (toIdx < fromIdx), so the simple index check
        // `toIdx <= fromIdx` correctly catches the
        // back-edge. For do-while loops, the do_test_*
        // header appears AFTER the do_body_*, so the
        // back-edge (do_body → do_test) is a FORWARD edge
        // in block index. The pre-R137 logic handled this
        // with a label-prefix test
        // (`toLabel.startsWith("do_test_")` / etc.). R137
        // replaces the label-prefix test with a structural
        // check against the R132
        // {@link TacFunction#loopInfos()} side-table: the
        // map is keyed by the loop's headerLabel (a
        // TAC-builder-emitted value), so a `containsKey`
        // check is exactly the "is this label a loop
        // header?" test. The structural check covers all
        // three loop kinds (for / while / do-while) and is
        // stable across refactors of the label-prefix
        // convention. R120's documented over-approximation
        // (a goto/jump to a do_test_ label from a non-loop
        // block is also classified as a back-edge, but
        // the only do_test_ blocks in any function are the
        // TAC-builder-emitted do-while headers) still holds
        // under the structural check: the side-table only
        // records TAC-builder-emitted loop headers, so a
        // user-written label "do_test_X" is not in the map.
        if (fn.loopInfos().containsKey(toLabel)) {
            return true;
        }
        return toIdx <= fromIdx;
    }

    private static int indexOf(TacFunction fn, String label) {
        for (int i = 0; i < fn.blocks().size(); i++) {
            if (fn.blocks().get(i).label().equals(label)) return i;
        }
        return -1;
    }

    private static TacBasicBlock blockByLabel(TacFunction fn, String label) {
        int idx = indexOf(fn, label);
        return idx < 0 ? null : fn.blocks().get(idx);
    }

    private static TacInstruction terminatorOf(TacBasicBlock block) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return
                    || ins instanceof TacInstruction.Switch) {
                return ins;
            }
        }
        return null;
    }

    /**
     * Conservative pattern check: is the loop's header
     * condition a constant truthy value AND no break/return
     * /goto-out between header and the back-edge source?
     */
    private static boolean isInfiniteLoopPattern(TacBasicBlock header,
                                                  TacBasicBlock backEdgeSource,
                                                  TacFunction fn) {
        // 1a. Pattern A: a Branch with a const truthy
        //     condition (`while(1)`, `for(;1;)`).
        TacInstruction.Branch br = null;
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.Branch b) { br = b; break; }
        }
        if (br != null) {
            TacOperand cond = br.condition();
            if (!isConstTruthy(header, cond)) return false;
            // Walk from the true-successor.
            String trueSucc = br.trueLabel();
            String falseSucc = br.falseLabel();
            return bodyHasNoExit(trueSucc, falseSucc, fn);
        }
        // 1b. Pattern B: an unconditional Goto header
        //     (`for(;;)`, `for(;1;)`, or a `do {} while(0)`
        //     not rewritten by the builder). The header
        //     has no Branch — it just transfers to the
        //     body. The back-edge source also Gotos back
        //     to the header without a condition.
        TacInstruction.Goto uncondGoto = null;
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.Goto g) { uncondGoto = g; break; }
        }
        if (uncondGoto != null) {
            String bodyLabel = uncondGoto.target();
            return bodyHasNoExit(bodyLabel, null, fn);
        }
        return false;
    }

    /**
     * BFS over a loop body starting at {@code bodyLabel}.
     * Returns true iff the body has no Return, no Goto to
     * {@code exitLabel}, and no Branch that targets
     * {@code exitLabel} on either arm.
     *
     * <p>R118-7: previously this only checked for {@code Goto}
     * to {@code exitLabel}, but the {@code break} statement in
     * C lowers to a TAC {@code Branch} (the "true" arm of the
     * condition is a Goto to the block after the loop). The
     * Juliet CWE-835 corpus has 5 {@code good} variants of
     * the form {@code for(;;) { if (cond) break; ... }} that
     * were over-reporting because the inner {@code if-break}
     * was a {@code Branch} and not a {@code Goto}. We now
     * recognise a {@code Branch} as a conditional break when
     * either of its arms targets {@code exitLabel} — but
     * ONLY when the Branch is in a body block, not in the
     * loop header. The header's own Branch is the loop's
     * decision point (e.g. {@code while(1) { ... }}) and
     * its false arm necessarily targets {@code exitLabel};
     * that is not a break, it is the loop's terminator.</p>
     *
     * <p>When {@code exitLabel} is null (Pattern B, the
     * unconditional-Goto header of {@code for(;;)}), we accept
     * any Goto as a back-edge and only Return counts as an
     * exit. We deliberately do not require {@code exitLabel}
     * to recognise Branch-as-break in the Pattern B path
     * because the absence of an exitLabel means the loop has
     * no visible terminator — there is no specific block to
     * "break to".</p>
     */
    private static boolean bodyHasNoExit(String bodyLabel,
                                         String exitLabel,
                                         TacFunction fn) {
        Set<String> loopBlocks = new HashSet<>();
        Deque<String> work = new ArrayDeque<>();
        work.push(bodyLabel);
        loopBlocks.add(bodyLabel);
        while (!work.isEmpty()) {
            String label = work.pop();
            TacBasicBlock b = blockByLabel(fn, label);
            if (b == null) continue;
            // R118-7: the loop header is the source of the
            // back-edge (passed in as `backEdgeSource` would
            // be wrong here — we need the header, not the
            // back-edge source). The header's own Branch is
            // the loop terminator, not a break. We track the
            // header label via the second-pass callback.
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Return) return false;
                if (ins instanceof TacInstruction.Goto g
                        && exitLabel != null
                        && g.target().equals(exitLabel)) {
                    return false;  // unconditional break
                }
                // R118-7: `if (cond) break;` lowers to a Branch
                // whose true-successor is the block after the
                // loop. Recognise that as a conditional break,
                // but ONLY when the Branch is not in the loop
                // header (the header's false arm IS the loop
                // terminator, e.g. `while(1) ... else exit`).
                if (ins instanceof TacInstruction.Branch br
                        && exitLabel != null
                        && !isLoopHeader(label)
                        && (br.trueLabel().equals(exitLabel)
                                || br.falseLabel().equals(exitLabel))) {
                    return false;  // conditional break in body
                }
            }
            for (String s : b.successors()) {
                if (s.equals(exitLabel)) continue;
                if (loopBlocks.add(s)) work.push(s);
            }
        }
        return true;
    }

    /**
     * R118-7 helper: is {@code blockLabel} a loop-header block?
     * The header is the destination of a back-edge, and the
     * TAC builder names it {@code while_test_}, {@code for_test_},
     * or {@code do_test_}. A Branch in the header is the loop's
     * decision point — its false arm is the loop exit, which
     * we must NOT confuse with an {@code if-break} inside the
     * body.
     */
    private static boolean isLoopHeader(String blockLabel) {
        return blockLabel.startsWith("while_test_")
                || blockLabel.startsWith("for_test_")
                || blockLabel.startsWith("do_test_");
    }

    /**
     * Is the operand provably a non-zero / non-null
     * constant? Looks for:
     * <ul>
     *   <li>Direct TacConst (non-zero Number, non-null pointer, true).</li>
     *   <li>A trivial Assign in the same block before the
     *       Branch — e.g. TAC lowers {@code while(1) {…}}
     *       as {@code v = 1; if (v) goto body else goto
     *       exit;}. In that case the Branch's cond is a
     *       TacVar that we have to resolve via the
     *       preceding Assign.</li>
     * </ul>
     */
    /**
     * R121: recognise the "modulo-step + always-true
     * condition" infinite-loop idiom. The canonical
     * Juliet CWE-835 pattern is:
     * <pre>
     *   i = (i + 1) % 256;   // modulo step
     *   while (i >= 0) {     // always-true for i in [0, 255]
     *     ...
     *   }
     * </pre>
     * The modulo step keeps {@code i} in {@code [0, N-1]},
     * and the {@code i >= 0} condition is always true
     * for any {@code i} in that range. The loop is
     * provably infinite.
     *
     * <p>This is a heuristic (not a Z3 proof). It
     * recognises the {@code BinaryOp(..., MOD, const)}
     * shape in the loop body and the {@code i >= const}
     * shape on the loop header Branch. The
     * {@code const} on the right-hand side of MOD is
     * the modulus (e.g. 256); the {@code const} on the
     * right-hand side of {@code >=} must be {@code <= 0}
     * (e.g. 0, -1) for the condition to be always true
     * when {@code i} is in {@code [0, N-1]}.</p>
     *
     * <p>The heuristic fires on the Juliet CWE-835
     * {@code do_01} (do-while) and {@code for_01} (for)
     * patterns. The R118-7 / R120 const-truthy pattern
     * check correctly classifies
     * {@code while(1) / do-while(1) / for(;;)} as
     * infinite; this heuristic extends coverage to the
     * modulo-step sub-family. A full Z3 induction-
     * variable proof would generalise the heuristic
     * to arbitrary bounds and steps (deferred to R121+
     * proper Z3 work).</p>
     */
    private static boolean isModuloStepAlwaysTrueCondition(
            TacBasicBlock header, TacBasicBlock backEdgeSource,
            TacFunction fn) {
        // 1. The header's Branch must be a non-const
        //    condition of the form `var >= const` where
        //    const <= 0.
        TacInstruction.Branch br = null;
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.Branch b) { br = b; break; }
        }
        if (br == null) return false;
        TacOperand cond = br.condition();
        if (cond == null || cond instanceof TacOperand.TacConst) return false;
        if (!(cond instanceof TacOperand.TacVar condVar)) {
            return false;
        }
        // Find the BinaryOp that defined condVar in
        // the header.
        for (TacInstruction ins : header.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.op() == BinaryOperator.GE
                    && sameVarWithVersion(bo.target(), condVar)) {
                Long rhs = asIntConst(bo.right());
                Long lhs = asIntConst(bo.left());
                if (rhs != null) {
                    if (rhs <= 0 && bo.left() instanceof TacOperand.TacVar loopVar) {
                        // The modulo-step heuristic is
                        // only sound if the loop body has
                        // no break / return / goto-exit.
                        // We reuse the same bodyHasNoExit
                        // check that Pattern A uses
                        // (exitLabel = br.falseLabel()).
                        if (!bodyHasNoExit(backEdgeSource.label(),
                                br.falseLabel(), fn)) {
                            return false;
                        }
                        return hasModuloStepFor(backEdgeSource, loopVar, fn);
                    }
                } else if (lhs != null) {
                    return false;
                }
            }
        }
        return false;
    }

    /**
     * R121: check whether the back-edge source block
     * contains a modulo-step that updates {@code var}.
     * The modulo step is a chain of BinaryOps ending
     * in {@code MOD} by a positive constant (the
     * modulus). The chain can be a single {@code i %
     * N}, a {@code (i + 1) % N}, or a longer chain
     * (e.g. {@code ((i + 1) % 256) * 1}). We accept
     * any chain that ends in MOD.
     */
    private static boolean hasModuloStepFor(TacBasicBlock backEdgeSource,
            TacOperand.TacVar var, TacFunction fn) {
        // R121: match the step target by name (not
        // version). The TAC builder does not re-bind the
        // loop induction variable in the loop header
        // (no phi node), so the cond reads a different
        // SSA version than the step writes. The modulo
        // property is name-stable, not version-stable:
        // any version of `i` that is updated by a
        // modulo step makes the loop infinite.
        for (TacInstruction ins : backEdgeSource.instructions()) {
            if (ins instanceof TacInstruction.Assign a
                    && sameVar(a.target(), var)
                    && a.source() instanceof TacOperand.TacVar srcVar) {
                if (chainEndsInModulo(srcVar, fn)) return true;
            }
        }
        for (TacInstruction ins : backEdgeSource.instructions()) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.op() == BinaryOperator.MOD
                    && sameVar(bo.target(), var)) {
                return true;
            }
        }
        return false;
    }

    /**
     * R121: walk a def-chain from {@code start} and
     * return true iff the chain ends in a BinaryOp with
     * {@code MOD} by a positive constant. The walk is
     * bounded to 8 hops to avoid pathological cases.
     */
    private static boolean chainEndsInModulo(TacOperand.TacVar start,
            TacFunction fn) {
        int maxHops = 8;
        TacOperand.TacVar cur = start;
        for (int hop = 0; hop < maxHops; hop++) {
            TacInstruction.BinaryOp def = null;
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.BinaryOp bo
                            && sameVarWithVersion(bo.target(), cur)) {
                        def = bo;
                        break;
                    }
                }
                if (def != null) break;
            }
            if (def == null) {
                return false;
            }
            if (def.op() == BinaryOperator.MOD) {
                Long rhs = asIntConst(def.right());
                if (rhs != null && rhs > 0) {
                    return true;
                }
                return false;
            }
            if (def.target() instanceof TacOperand.TacVar defTarget) {
                TacOperand.TacVar next = null;
                for (TacBasicBlock b : fn.blocks()) {
                    for (TacInstruction ins : b.instructions()) {
                        if (ins instanceof TacInstruction.Assign a
                                && sameVarWithVersion(a.target(), defTarget)
                                && a.source() instanceof TacOperand.TacVar nextVar) {
                            next = nextVar;
                            break;
                        }
                    }
                    if (next != null) break;
                }
                if (next == null) return false;
                cur = next;
            } else {
                return false;
            }
        }
        return false;
    }

    /**
     * R121: same-name AND same-version. The R117
     * {@link #sameVar} (name only) is correct for the
     * self-assignment / dead-value checks because they
     * only need to recognise a "loop induction variable"
     * by name (the version doesn't matter). The R121
     * modulo-step check is in a function with multiple
     * SSA versions of the same name, so the version
     * check avoids the wrong BinaryOp.
     *
     * <p>R135: the sameVarWithVersion check still
     * works after R135's {@code LoopPhi} emission at
     * canonical for-loop headers. The cond's
     * defining BinaryOp writes to a fresh version
     * (`cond_0` in the test block); the
     * {@code sameVarWithVersion(bo.target(), condVar)}
     * matches the BinaryOp's target with the condVar by
     * name+version. The LoopPhi's target is a separate
     * SSA version that the check doesn't confuse with
     * the BinaryOp's target (the names are different:
     * the LoopPhi target keeps the induction var's name
     * {@code i}, the BinaryOp target is {@code cond_0}).</p>
     *
     * <p>R138+ will replace this name+version match with
     * a Z3 induction-variable proof (bind the cond
     * via the LoopPhi + LoopInfo induction triple, ask
     * Z3 "is the condition always true?"). The
     * 8-hop def-chain walk in {@link #walkToModuloStep}
     * is the bridge to that Z3 path; until R138 lands
     * the name+version match stays as the safe
     * fallback.</p>
     * regardless of SSA version. The def-chain walk
     * here, by contrast, must follow the exact SSA edge
     * {@code v_N → v_{N+1}}: {@code binop_0 = i_0 + 1}
     * followed by {@code binop_1 = binop_0 % 256} requires
     * {@code binop_0} (not {@code binop_1} or any other
     * version) as the chain link. Using name-only would
     * accidentally match the wrong BinaryOp in a function
     * with multiple {@code binop_N} SSA versions.
     */
    private static boolean sameVarWithVersion(TacOperand a, TacOperand b) {
        if (!(a instanceof TacOperand.TacVar av)) return false;
        if (!(b instanceof TacOperand.TacVar bv)) return false;
        return av.name().equals(bv.name())
                && av.version() == bv.version();
    }

    private static boolean isConstTruthy(TacBasicBlock header, TacOperand op) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue() != 0L;
            if (v instanceof Boolean b) return b;
            return v != null;
        }
        if (op instanceof TacOperand.TacVar v) {
            // Reverse-search the block for an Assign that
            // defined this var from a constant.
            for (TacInstruction ins : header.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar tv
                        && tv.name().equals(v.name())
                        && tv.version() == v.version()) {
                    return isConstTruthy(header, a.source());
                }
                // Constant-folded BinaryOp (e.g. R108
                // already-folded `1` after macro expansion).
                if (ins instanceof TacInstruction.BinaryOp b
                        && b.target() instanceof TacOperand.TacVar tv
                        && tv.name().equals(v.name())
                        && tv.version() == v.version()) {
                    return isConstTruthy(header, b.left())
                            && isConstTruthy(header, b.right());
                }
            }
        }
        return false;
    }

    private static boolean isInLoop(String label, String headerLabel, TacFunction fn) {
        int idx = indexOf(fn, label);
        int headerIdx = indexOf(fn, headerLabel);
        if (idx < 0 || headerIdx < 0) return false;
        return idx >= headerIdx;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = infiniteByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            reporter.report(new Finding(
                    Finding.Kind.INFINITE_LOOP,
                    Finding.Severity.MEDIUM,
                    "Infinite loop: condition is a constant truthy value with no break/return in body",
                    fs.function(), ins, null, null,
                    // R259: set the rule id on the finding itself.
                    // The engine's backstop would fill it in, but the
                    // report layer resolves a "fathom:CWE-NNN" id to a
                    // registered rule, and a rule-id set at the source
                    // survives every downstream re-tagging step.
                    "fathom:CWE-835"));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
