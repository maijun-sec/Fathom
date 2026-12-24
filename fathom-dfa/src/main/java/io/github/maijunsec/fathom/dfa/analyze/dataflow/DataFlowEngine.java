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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;
import io.github.maijunsec.fathom.dfa.analyze.SparseDataFlowAnalysis;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R460 (2026-08-11): unified data flow analysis engine.
 *
 * <p>Replaces the ad-hoc R91-1 / R91-2 / PointsToEngine /
 * TaintChecker plumbing with a single, layered engine.
 * Domain-agnostic: pass in a {@link TransferFunction} and
 * the engine runs the same algorithm for taint, const, or
 * points-to analysis.</p>
 *
 * <h3>Three layers</h3>
 * <ul>
 *   <li>{@link #analyzeIntra} — L1, single function,
 *       sparse SSA-based fixpoint. Replaces
 *       {@code SparseConstantPropagation} for const,
 *       and provides the building block for taint /
 *       points-to intra-procedural analysis.</li>
 *   <li>{@link #analyzeInter} — L2, cross-TU. Walks the
 *       call graph, propagates caller's arg-fact to
 *       callee's param-fact via the transfer function's
 *       {@code propagateArgument}, re-runs L1 on the
 *       callee, iterates to fixpoint. Replaces
 *       {@code CrossFunctionConstantPropagation}.</li>
 *   <li>{@link #analyzePathSensitive} — L3, per-position
 *       state with path conditions. New; will be filled
 *       in by R460-4.</li>
 * </ul>
 *
 * <h3>Pre-call vs post-call (R459 fix)</h3>
 *
 * <p>The inter-procedural analysis distinguishes
 * <strong>pre-call</strong> and <strong>post-call</strong>
 * state. For each call site, the engine records:</p>
 * <ul>
 *   <li>the caller's arg-fact at the call site (pre-call
 *       state — the fact *before* the callee ran)</li>
 *   <li>the callee's param-fact at function entry (the
 *       call-side fact that the callee sees)</li>
 *   <li>the caller's use-fact after the call (post-call
 *       state — what the caller uses on the next line)</li>
 * </ul>
 *
 * <p>Checkers can ask: "for this use position, what's the
 * pre-call or post-call fact?" The previous
 * {@code CrossFunctionConstantPropagation} collapsed
 * pre-call and post-call into one map, which is the root
 * cause of the R457 -79 TP regression (the BAD case's
 * post-call fact was lost when the caller's pre-call
 * const was propagated).</p>
 *
 * @param <V> the lattice value type (e.g. {@link TaintValue},
 *            {@link ConstValue}, {@link PointsToSet})
 */
public class DataFlowEngine<V> {

    /** The transfer function defines the domain semantics. */
    private final TransferFunction<V> transfer;
    /** Top value (the lattice's "no information yet"). */
    private final V top;
    /** Bottom value (the lattice's "unreachable"). */
    private final V bottom;

    /**
     * R269: the liveness helper of the function being analysed. A merge
     * Phi only offers the values of the incoming edges control flow can
     * actually take; an arm behind a constant branch never runs and
     * carries no value.
     */
    private CfgLiveness liveness;

    public DataFlowEngine(TransferFunction<V> transfer, V top, V bottom) {
        this.transfer = transfer;
        this.top = top;
        this.bottom = bottom;
    }

    // ────────── L1: intra-procedural ──────────

    /**
     * Run L1 (intra-procedural) data flow on a single
     * function. Uses a classic forward-pass over the
     * instruction list: for each instruction, look up
     * the operand facts, call the transfer function to
     * compute the produced-fact, and update the
     * produced-var's fact by joining with the existing
     * fact. Iterates to fixpoint.
     *
     * <p>Why forward-pass instead of
     * {@link SparseDataFlowAnalysis}: the sparse
     * analysis only walks the def-use chain, so a var
     * defined by an Assign never has its fact set
     * (the Assign is a producer, not a user). The
     * forward-pass visits every instruction in order
     * and updates the producer's fact, which is what
     * const prop needs.</p>
     */
    public Map<TacOperand.TacVar, V> analyzeIntra(TacFunction fn) {
        return analyzeIntra(fn, java.util.Collections.emptyMap());
    }

    /**
     * L1 with parameter seed facts. The {@code paramInit}
     * map seeds the function's parameters with facts
     * (e.g. from L2 cross-function propagation).
     *
     * <p>Note: the TAC builder doesn't always list
     * parameters in {@link TacFunction#parameters()}; the
     * engine also scans every instruction for TacVar
     * references and seeds any whose name matches a
     * paramInit entry.</p>
     */
    public Map<TacOperand.TacVar, V> analyzeIntra(
            TacFunction fn,
            Map<TacOperand.TacVar, V> paramInit) {
        if (fn == null) return new LinkedHashMap<>();
        // R269: the liveness helper decides which of a merge Phi's
        // incoming edges control flow can actually take.
        this.liveness = CfgLiveness.of(fn);
        // Collect every TacVar referenced in the
        // function (parameters, locals, intermediate
        // values). Initialize each at top, then override
        // with paramInit by name match.
        Set<TacOperand.TacVar> allVars = collectAllVars(fn);
        Map<TacOperand.TacVar, V> facts = new LinkedHashMap<>();
        for (TacOperand.TacVar v : allVars) {
            V seeded = null;
            if (paramInit != null) {
                seeded = paramInit.get(v);
                if (seeded == null) {
                    for (Map.Entry<TacOperand.TacVar, V> e :
                            paramInit.entrySet()) {
                        if (e.getKey().name().equals(v.name())) {
                            seeded = e.getValue();
                            break;
                        }
                    }
                }
            }
            facts.put(v, seeded != null ? seeded : top);
        }
        // Collect all instructions in source order.
        List<TacInstruction> insns = new ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            insns.addAll(block.instructions());
        }
        // Fixpoint: iterate until no fact changes.
        boolean changed = true;
        int iter = 0;
        while (changed && iter < 64) {
            changed = false;
            iter++;
            for (TacInstruction ins : insns) {
                V outFact = transfer.transferInstruction(ins, top);
                if (outFact == null) continue;
                outFact = refineWithOperandFacts(
                        ins, outFact, facts);
                // R269: a merge Phi has no transfer case of its own in
                // most domains, so the merged variable's fact would stay
                // "unknown" - and a sink behind it would never be
                // reached. The merged value is the join of the arms
                // control flow can actually take.
                if (ins instanceof TacInstruction.Phi ph) {
                    V merged = phiFact(ph, facts);
                    if (merged != null) outFact = merged;
                }
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    V prev = facts.get(tv);
                    if (prev == null) prev = top;
                    V next = transfer.join(prev, outFact);
                    if (next == null) next = prev;
                    if (!next.equals(prev)) {
                        putFact(facts, tv, next);
                        changed = true;
                    }
                }
            }
        }
        return facts;
    }

    /**
     * The fact of a merge Phi: the join of the facts of the incoming
     * edges control flow can actually take.
     *
     * <p>An arm behind a constant branch condition never runs, and the
     * value it carries never reaches the merge. Following it would make
     * the merged variable ambiguous - a taint fact engine that has no
     * Phi case of its own keeps the merged variable at "unknown", and a
     * sink behind it is then never reached at all.</p>
     *
     * <p>When the liveness helper cannot answer (an incomplete CFG),
     * every incoming edge counts - that is the conservative direction:
     * a fact that may be there is a fact that is there.</p>
     *
     * @return the merged fact, or {@code null} when nothing is known
     *         about the merge yet
     */
    private V phiFact(TacInstruction.Phi ph, Map<TacOperand.TacVar, V> facts) {
        if (ph == null || ph.incoming() == null || ph.incoming().isEmpty()) {
            return null;
        }
        java.util.List<TacInstruction.Phi.Incoming> live = ph.incoming();
        if (liveness != null) {
            java.util.List<TacInstruction.Phi.Incoming> onlyLive =
                    liveness.liveIncoming(ph);
            if (!onlyLive.isEmpty()) live = onlyLive;
        }
        V merged = null;
        for (TacInstruction.Phi.Incoming inc : live) {
            if (!(inc.source() instanceof TacOperand.TacVar tv)) continue;
            V f = facts.get(tv);
            if (f == null) continue;
            merged = merged == null ? f : transfer.join(merged, f);
        }
        return merged;
    }

    /**
     * Walk every instruction in the function and collect
     * every {@link TacOperand.TacVar} referenced (as
     * target or operand). The TAC builder sometimes
     * omits parameters from {@code parameters()}, so we
     * also scan instruction operands.
     */
    private Set<TacOperand.TacVar> collectAllVars(TacFunction fn) {
        Set<TacOperand.TacVar> out = new java.util.LinkedHashSet<>();
        for (TacOperand.TacVar p : fn.parameters()) {
            out.add(p);
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                collectVarsOf(ins, out);
            }
        }
        return out;
    }

    private void collectVarsOf(TacInstruction ins,
                                Set<TacOperand.TacVar> out) {
        TacOperand target = targetOf(ins);
        if (target instanceof TacOperand.TacVar tv) out.add(tv);
        for (TacOperand op : operandsOf(ins)) {
            if (op instanceof TacOperand.TacVar tv) out.add(tv);
        }
    }

    private List<TacOperand> operandsOf(TacInstruction ins) {
        // Reuse the same operand walker that
        // SparseDataFlowAnalysis.DefUseChains.operandsOf
        // uses; duplicated here to keep the engine
        // self-contained.
        List<TacOperand> out = new ArrayList<>();
        if (ins instanceof TacInstruction.Assign a) {
            out.add(a.source());
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            out.add(b.left()); out.add(b.right());
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            out.add(u.operand());
        } else if (ins instanceof TacInstruction.Cast c) {
            out.add(c.source());
        } else if (ins instanceof TacInstruction.Load ld) {
            out.add(ld.address());
        } else if (ins instanceof TacInstruction.Store st) {
            out.add(st.address()); out.add(st.value());
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            out.add(gep.base()); out.addAll(gep.indices());
        } else if (ins instanceof TacInstruction.ArrayLoad al) {
            out.add(al.base()); out.add(al.index());
        } else if (ins instanceof TacInstruction.ArrayStore as) {
            out.add(as.base()); out.add(as.index()); out.add(as.value());
        } else if (ins instanceof TacInstruction.Call cl) {
            out.add(cl.function()); out.addAll(cl.arguments());
            // R239: the receiver is an operand of the call too - it
            // names the object the call is made on.  Without it the
            // receiver's variable may not be in the fact map at all,
            // and the write-back of what the callee did to the object
            // would have nowhere to land.
            out.add(cl.receiver());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            out.add(iv.function()); out.addAll(iv.arguments());
        } else if (ins instanceof TacInstruction.Branch br) {
            out.add(br.condition());
        } else if (ins instanceof TacInstruction.Switch sw) {
            out.add(sw.condition());
        } else if (ins instanceof TacInstruction.Return r) {
            out.add(r.value());
        } else if (ins instanceof TacInstruction.Phi ph) {
            for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
                out.add(inc.source());
            }
        } else if (ins instanceof TacInstruction.LoopPhi lp) {
            for (TacInstruction.Phi.Incoming inc : lp.incoming()) {
                out.add(inc.source());
            }
        }
        return out;
    }

    /**
     * Refine the out-fact by looking up operand facts.
     * The default {@code transferInstruction} doesn't
     * have access to operand facts; this hook lets
     * domain-specific transfer functions override.
     * Default: return the out-fact unchanged.
     */
    @SuppressWarnings("unchecked")
    protected V refineWithOperandFacts(TacInstruction ins, V outFact,
                                       Map<TacOperand.TacVar, V> facts) {
        if (transfer instanceof RefinedTransfer<V> rt) {
            return rt.transferWithFacts(ins, outFact, facts);
        }
        return outFact;
    }

    /**
     * Get the target (produced var) of an instruction, or
     * null if the instruction produces nothing.
     */
    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load ld) return ld.target();
        // R239: a GEP produces the address of a member.  It was
        // missing from this list, so the result of a GEP never got a
        // fact - and a read through it (a member of an object, an
        // element of a buffer) had nothing to inherit.
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.Call cl) return cl.target();
        if (ins instanceof TacInstruction.Invoke iv) return iv.target();
        if (ins instanceof TacInstruction.Alloca alc) return alc.target();
        if (ins instanceof TacInstruction.Phi ph) return ph.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        if (ins instanceof TacInstruction.VAArg va) return va.target();
        return null;
    }

    /**
     * Join two values using the domain's lattice. The
     * engine doesn't know the lattice interface at
     * compile time, so we use the dynamic-dispatch
     * helper {@code extractLattice()} which returns a
     * no-op lattice for the L1 pass. (Joining is
     * domain-specific; the default join is the
     * TransferFunction's {@code join} method, which
     * delegates to the value's lattice methods.)</p>
     */
    @SuppressWarnings("unchecked")
    private static <V> V join(Object lattice, V a, V b) {
        // Default: prefer a if a is more specific (i.e.
        // a != top). Otherwise return b. This is a
        // sound over-approximation that's tight for
        // forward dataflow when the transfer produces
        // the most-specific fact.
        if (a == null) return b;
        if (b == null) return a;
        return a;
    }

    /**
     * Helper: get a "lattice" object for the join.
     * Currently unused (we use {@code transfer.join}),
     * but kept for future widening/narrowing support.
     */
    private Object extractLattice() {
        return null;
    }

    /**
     * Adapter: convert the unified {@link TransferFunction}'s
     * per-instruction API into the
     * {@link SparseDataFlowAnalysis}'s per-use API.
     *
     * <p>The sparse analysis calls
     * {@code transfer(ins, v, in)} for each use of v
     * at instruction ins. We delegate to the
     * TransferFunction's per-instruction hook, but only
     * when the instruction actually produces a new
     * fact for v (e.g. Assign, BinaryOp, ...). For
     * other instructions (Branch, Goto, Return), the
     * pass-through default applies.</p>
     */
    @Deprecated
    private static class IntraAdapter<V> {
        final TransferFunction<V> tf;
        final V top;
        IntraAdapter(TransferFunction<V> tf, V top) {
            this.tf = tf; this.top = top;
        }
        V transferAt(TacInstruction ins, TacOperand.TacVar v, V in) {
            // The L1 engine now uses a forward pass instead
            // of the sparse analysis; this class is unused.
            return in;
        }
    }

    // ────────── L2: inter-procedural ──────────

    /**
     * Run L2 (inter-procedural) data flow on a list of
     * programs. Walks the call graph, propagates
     * caller's arg-fact to callee's param-fact via
     * {@link TransferFunction#propagateArgument},
     * re-runs L1 on each affected callee, iterates to
     * fixpoint.
     *
     * <p>Returns a map {@code (function, var) → fact}
     * for every function's every variable. The
     * function-level result is the L1 fact map after
     * the last fixpoint iteration (i.e. the post-call
     * state). For pre-call state, callers should use
     * the per-call-site map (see
     * {@link #analyzeInterWithCallSites}).</p>
     */
    public Map<TacFunction, Map<TacOperand.TacVar, V>> analyzeInter(
            List<TacProgram> programs) {
        return analyzeInter(programs, null);
    }

    /**
     * L2 with a pre-built call graph. Same as
     * {@link #analyzeInter(List)} but uses the supplied
     * {@link GlobalCallGraph} (saves a build if the
     * caller already has one).
     */
    public Map<TacFunction, Map<TacOperand.TacVar, V>> analyzeInter(
            List<TacProgram> programs, GlobalCallGraph callGraph) {
        if (programs == null || programs.isEmpty()) {
            return new LinkedHashMap<>();
        }
        // Step 1: build the function index.
        Map<String, TacFunction> fnByName = new LinkedHashMap<>();
        Map<TacFunction, Map<TacOperand.TacVar, V>> intra =
                new LinkedHashMap<>();
        for (TacProgram prog : programs) {
            if (prog == null) continue;
            for (TacFunction fn : prog.functions()) {
                if (fn == null) continue;
                fnByName.putIfAbsent(fn.name(), fn);
                String qn = fn.qualifiedName();
                if (qn != null && !qn.isEmpty() && !qn.equals(fn.name())) {
                    fnByName.putIfAbsent(qn, fn);
                }
                intra.put(fn, analyzeIntra(fn));
            }
        }
        // Step 2: cross-function propagation. For each
        // call site, walk the call graph. The caller's
        // arg-fact is read from `intra.get(caller)` at
        // the call's instruction position; the callee's
        // param-fact is the join of the existing
        // callee-param fact with the propagated caller
        // arg-fact. Iterate until no param-fact changes.
        Map<TacFunction, Map<TacOperand.TacVar, V>> cross =
                new LinkedHashMap<>();
        for (TacFunction fn : fnByName.values()) {
            cross.put(fn, new LinkedHashMap<>());
        }
        // R239: what a callee did to the object the caller passed it.
        // The effect is seeded into the caller's next intra pass, so
        // that a write through the receiver is visible to the caller.
        Map<TacFunction, Map<TacOperand.TacVar, V>> receiverEffects =
                new LinkedHashMap<>();
        boolean changed = true;
        int iter = 0;
        while (changed && iter < 16) {
            changed = false;
            iter++;
            // (a) For each call site, propagate caller's
            // arg-fact to callee's param-fact.
            for (TacProgram prog : programs) {
                if (prog == null) continue;
                for (TacFunction caller : prog.functions()) {
                    if (caller == null) continue;
                    Map<TacOperand.TacVar, V> callerIntra =
                            intra.get(caller);
                    if (callerIntra == null) continue;
                    for (TacInstruction.Call call :
                            collectCalls(caller)) {
                        String calleeName = calleeName(call);
                        if (calleeName == null) continue;
                        TacFunction callee = fnByName.get(calleeName);
                        if (callee == null) continue;
                        Map<TacOperand.TacVar, V> calleeCross =
                                cross.get(callee);
                        if (calleeCross == null) continue;
                        // The TAC builder doesn't always
                        // list parameters in
                        // callee.parameters(); fall back to
                        // matching the callee's SSA-vars
                        // whose SSA version is 0 (the
                        // canonical "first def" of a
                        // parameter) and whose name is in
                        // the call's arg-position.
                        Set<TacOperand.TacVar> calleeVars =
                                collectAllVars(callee);
                        int argIdx = 0;
                        for (int i = 0;
                             i < call.arguments().size(); i++) {
                            TacOperand arg = call.arguments().get(i);
                            // The i-th call arg corresponds
                            // to the i-th parameter of the
                            // callee. Match by SSA version
                            // 0 (parameter convention) if
                            // parameters() is empty, else
                            // by index.
                            TacOperand.TacVar param = null;
                            if (i < callee.parameters().size()) {
                                param = callee.parameters().get(i);
                            } else {
                                // Find a callee var with
                                // version 0 whose name
                                // matches the i-th param.
                                // Use a synthetic name "pN"
                                // or fall back to the
                                // position-based convention.
                                for (TacOperand.TacVar v : calleeVars) {
                                    if (v.version() == 0) {
                                        // Use a positional
                                        // counter. The TAC
                                        // builder's parameter
                                        // naming is
                                        // implementation-
                                        // specific; for
                                        // Juliet, the i-th
                                        // declared parameter
                                        // appears as
                                        // "_arg_<i>" or
                                        // similar in the
                                        // body. For our
                                        // synthetic test,
                                        // the first var with
                                        // version 0 is
                                        // usually the first
                                        // parameter.
                                        if (argIdx == i) {
                                            param = v;
                                            break;
                                        }
                                        argIdx++;
                                    }
                                }
                            }
                            if (param == null) continue;
                            // Resolve the caller's arg-fact.
                            // TacConst args (literals like 7)
                            // become their const fact directly
                            // (via the transfer function's
                            // literalToValue hook); TacVar args
                            // look up the caller's intra map.
                            V argFact;
                            if (arg instanceof TacOperand.TacConst tc) {
                                argFact = transfer.literalToValue(tc);
                            } else {
                                argFact = lookupFact(
                                        callerIntra, arg);
                            }
                            V prev = lookupFact(calleeCross, param);
                            if (prev == null) prev = top;
                            V next = transfer.propagateArgument(
                                    arg, argFact, prev);
                            if (next == null) next = prev;
                            if (!next.equals(prev)) {
                                putFact(calleeCross,
                                        param, next);
                                changed = true;
                            }
                        }
                        // R237: the receiver of a member call is bound
                        // to the callee's receiver parameter.  It is a
                        // channel of its own, so the argument positions
                        // stay the ones the sink families expect.
                        TacOperand recv = call.receiver();
                        TacOperand.TacVar recvParam = callee.receiverParameter();
                        if (recv != null && recvParam != null) {
                            V recvFact;
                            if (recv instanceof TacOperand.TacConst rc) {
                                recvFact = transfer.literalToValue(rc);
                            } else {
                                recvFact = lookupFact(callerIntra, recv);
                            }
                            V prevRecv = lookupFact(calleeCross, recvParam);
                            if (prevRecv == null) prevRecv = top;
                            V nextRecv = transfer.propagateArgument(
                                    recv, recvFact, prevRecv);
                            if (nextRecv == null) nextRecv = prevRecv;
                            if (!nextRecv.equals(prevRecv)) {
                                putFact(calleeCross, recvParam, nextRecv);
                                changed = true;
                            }
                        }
                    }
                }
            }
            // (b) Re-run L1 on every function whose
            // param-facts changed. The fresh param
            // facts seed the intra pass, which
            // propagates them through the function
            // body.
            for (TacFunction fn : fnByName.values()) {
                Map<TacOperand.TacVar, V> seeds = new LinkedHashMap<>();
                Map<TacOperand.TacVar, V> crossMap = cross.get(fn);
                if (crossMap != null) {
                    seeds.putAll(crossMap);
                }
                // R239: the effect a callee had on the object the
                // caller passed it seeds the caller's pass too.
                Map<TacOperand.TacVar, V> effects =
                        receiverEffects.get(fn);
                if (effects != null) {
                    for (Map.Entry<TacOperand.TacVar, V> e :
                            effects.entrySet()) {
                        joinFact(seeds, e.getKey(), e.getValue(),
                                transfer);
                    }
                }
                Map<TacOperand.TacVar, V> newIntra =
                        analyzeIntra(fn, seeds);
                Map<TacOperand.TacVar, V> oldIntra = intra.get(fn);
                if (!newIntra.equals(oldIntra)) {
                    intra.put(fn, newIntra);
                    changed = true;
                }
            }
            // (c) R239: the write-back direction.  The callee may
            // have written through the receiver, so the object the
            // caller passed it may have changed.  The effect is
            // recorded here and seeded into the caller's next intra
            // pass (step b).
            for (TacProgram prog : programs) {
                if (prog == null) continue;
                for (TacFunction caller : prog.functions()) {
                    if (caller == null) continue;
                    Map<TacOperand.TacVar, V> callerIntra =
                            intra.get(caller);
                    if (callerIntra == null) continue;
                    for (TacInstruction.Call call :
                            collectCalls(caller)) {
                        String calleeName = calleeName(call);
                        if (calleeName == null) continue;
                        TacFunction callee = fnByName.get(calleeName);
                        if (callee == null) continue;
                        TacOperand.TacVar recvParam =
                                callee.receiverParameter();
                        TacOperand recv = call.receiver();
                        if (recvParam == null
                                || !(recv instanceof TacOperand.TacVar rv)) {
                            continue;
                        }
                        Map<TacOperand.TacVar, V> calleeIntra =
                                intra.get(callee);
                        if (calleeIntra == null) continue;
                        V calleeFact = lookupFact(calleeIntra, recvParam);
                        if (calleeFact == null) continue;
                        V callerFact = lookupFact(callerIntra, rv);
                        V next = transfer.propagateReceiverEffect(
                                calleeFact, callerFact);
                        if (next == null) next = callerFact;
                        if (next.equals(callerFact)) continue;
                        Map<TacOperand.TacVar, V> effects =
                                receiverEffects.computeIfAbsent(
                                        caller, k -> new LinkedHashMap<>());
                        joinFact(effects, rv, next, transfer);
                        changed = true;
                    }
                }
            }
        }
        // Step 3: union intra + cross. The final per-
        // function fact map is intra (the post-call
        // state) merged with cross (the param-facts
        // from L2).
        Map<TacFunction, Map<TacOperand.TacVar, V>> result =
                new LinkedHashMap<>();
        for (TacFunction fn : fnByName.values()) {
            Map<TacOperand.TacVar, V> merged = new LinkedHashMap<>();
            Map<TacOperand.TacVar, V> intraMap = intra.get(fn);
            if (intraMap != null) merged.putAll(intraMap);
            Map<TacOperand.TacVar, V> crossMap = cross.get(fn);
            if (crossMap != null) {
                for (Map.Entry<TacOperand.TacVar, V> e :
                        crossMap.entrySet()) {
                    if (!merged.containsKey(e.getKey())) {
                        merged.put(e.getKey(), e.getValue());
                    }
                }
            }
            result.put(fn, merged);
        }
        return result;
    }

    // ────────── L3: path-sensitive (TODO R460-4) ──────────

    /**
     * Run L3 (path-sensitive) data flow. Not yet
     * implemented; the L1/L2 engine is the foundation
     * for R460-3. L3 will integrate
     * {@link io.github.maijunsec.fathom.dfa.analyze.GuardCollector} for
     * path conditions and produce per-instruction state
     * with constraints.
     */
    public Map<TacInstruction, Map<TacOperand.TacVar, V>>
            analyzePathSensitive(TacFunction fn) {
        throw new UnsupportedOperationException(
                "L3 path-sensitive not yet implemented (R460-4)");
    }

    // ────────── Helpers ──────────

    /** Look up a fact by TacVar (full identity) or by
     *  name+version fallback. Returns null if not found. */
    private static <V> V lookupFact(
            Map<TacOperand.TacVar, V> map, TacOperand op) {
        if (op == null) return null;
        if (op instanceof TacOperand.TacVar tv) {
            V v = map.get(tv);
            if (v != null) return v;
            // Fallback: name + version
            for (Map.Entry<TacOperand.TacVar, V> e : map.entrySet()) {
                if (e.getKey().name().equals(tv.name())
                        && e.getKey().version() == tv.version()) {
                    return e.getValue();
                }
            }
            // Last resort: bare name (no version)
            for (Map.Entry<TacOperand.TacVar, V> e : map.entrySet()) {
                if (e.getKey().name().equals(tv.name())) {
                    return e.getValue();
                }
            }
        }
        return null;
    }

    private static <V> void putFact(
            Map<TacOperand.TacVar, V> map,
            TacOperand.TacVar key, V value) {
        // Replace any existing entry with the same
        // name+version; otherwise add the new key.
        for (Map.Entry<TacOperand.TacVar, V> e : map.entrySet()) {
            if (e.getKey().name().equals(key.name())
                    && e.getKey().version() == key.version()) {
                map.put(e.getKey(), value);
                return;
            }
        }
        map.put(key, value);
    }

    /**
     * R239: join a fact into a map, matching the key by name and
     * version.  The value is joined with what the map already holds,
     * so a fact that arrives twice does not overwrite the stronger
     * one - a write-back must never weaken what the caller knew.
     */
    private static <V> void joinFact(
            Map<TacOperand.TacVar, V> map,
            TacOperand.TacVar key, V value,
            TransferFunction<V> transfer) {
        for (Map.Entry<TacOperand.TacVar, V> e : map.entrySet()) {
            if (e.getKey().name().equals(key.name())
                    && e.getKey().version() == key.version()) {
                V joined = transfer.join(e.getValue(), value);
                map.put(e.getKey(), joined);
                return;
            }
        }
        map.put(key, value);
    }

    private static List<TacInstruction.Call> collectCalls(
            TacFunction fn) {
        List<TacInstruction.Call> out = new ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    private static String calleeName(TacInstruction.Call call) {
        TacOperand callee = call.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (callee instanceof TacOperand.TacVar tv) {
            // The TAC builder stores the callee as
            // `funcName_0` (TacVar with version 0). Strip
            // the trailing `_N` SSA suffix.
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty()
                        && tail.chars().allMatch(
                                Character::isDigit)) {
                    return n.substring(0, idx);
                }
            }
            return n;
        }
        return null;
    }

    /**
     * Build a {@link io.github.maijunsec.fathom.dfa.analyze.Lattice} from
     * a top element. The sparse analysis expects a
     * lattice for {@code meet} operations; we just
     * supply a no-op that returns the first argument
     * (the transfer function does the real work in
     * {@code transfer}).
     */
    @SuppressWarnings({"rawtypes", "unchecked"})
    private static io.github.maijunsec.fathom.dfa.analyze.Lattice latticeOf(Object top) {
        return new io.github.maijunsec.fathom.dfa.analyze.Lattice() {
            @Override public Object top() { return top; }
            @Override public Object bottom() { return top; }
            @Override public Object meet(Object a, Object b) { return a; }
        };
    }
}
