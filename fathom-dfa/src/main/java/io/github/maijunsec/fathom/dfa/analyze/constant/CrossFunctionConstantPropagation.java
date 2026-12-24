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
package io.github.maijunsec.fathom.dfa.analyze.constant;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.cg.ClassHierarchyIndex;
import io.github.maijunsec.fathom.dfa.cg.MemberDispatch;

/**
 * R91-2: cross-function constant propagation. Extends
 * {@link ConstantPropagation} with a call-site pass that
 * propagates each caller's known-constant argument value
 * into the corresponding formal parameter of the callee.
 *
 * <h2>Algorithm</h2>
 *
 * <p>For each function in the program, the per-var
 * {@link ConstantPropagation.ConstantValue} map
 * (R91-1) is the caller's view. The cross-function pass
 * then walks every call site, looks up each argument's
 * constant value in the caller's map, and (if the value
 * is a definite constant) records it as the callee's
 * formal-parameter constant.</p>
 *
 * <p>When a callee has multiple call sites with
 * conflicting constants (e.g. one caller passes
 * {@code "foo"}, another passes {@code "bar"}), the
 * result is {@link ConstantPropagation.ConstantValue#UNKNOWN}
 * &mdash; the conservative join. R91-2 doesn't try to be
 * smart about this; a future round could implement
 * per-call-site summaries or a more sophisticated lattice.</p>
 *
 * <h2>Why this matters for the 65-family fix</h2>
 *
 * <p>The Juliet 65-family {@code goodG2B} body is
 * {@code char * data = "constant"; tunnel_helper(data);}.
 * R91-1 reports {@code data} as {@code STRING("constant")}.
 * R91-2 propagates that to {@code tunnel_helper}'s
 * parameter. R91-3 will then use the propagated
 * classification to skip the forward taint's
 * auto-taint step for parameters with a definite
 * constant value, removing the {@code goodG2B ->
 * goodG2BSink} false positive at the source &mdash;
 * no corpus-specific naming convention required.</p>
 *
 * <p>For the {@code bad} case, the arg is the result of
 * {@code recv(...)} which R91-1 reports as
 * {@code UNKNOWN}. R91-2 leaves the callee's param
 * classification alone (or sets it to {@code UNKNOWN} if
 * every caller's arg is {@code UNKNOWN}), so the forward
 * taint keeps the auto-taint step and the TP is
 * preserved.</p>
 */
public final class CrossFunctionConstantPropagation {

    private CrossFunctionConstantPropagation() {}

    /**
     * R92-3 (2026-07-23): global shared map of the
     * cross-TU constant propagation result, indexed by
     * {@link TacFunction}. Populated by
     * {@link #ensurePrescanned} on the first engine
     * init, and read by every checker (via
     * {@code TaintChecker#r91PropagatedView} or its own
     * static reference) that needs the propagated
     * constant for a callee's parameter.
     */
    private static final Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> r92Global =
            new java.util.IdentityHashMap<>();

    /** R92-3: read access to the global cross-TU
     *  propagation result, used by
     *  {@code TaintChecker.r91PropagatedView}. */
    public static Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue> r92View(
                    TacFunction fn) {
        synchronized (R92_PRESCAN_LOCK) {
            return r92Global.get(fn);
        }
    }

    /**
     * R92-3 (2026-07-23): run the cross-TU R91-2 pre-scan
     * once for the engine. Safe to call from any checker's
     * {@code initEngine}; the underlying state is a
     * static map that the first call populates and later
     * calls reuse. Returns the (possibly empty) result so
     * callers that need immediate access don't need a
     * separate query.
     *
     * <p>This exists because the original R91-3 pre-scan
     * was inside {@code TaintChecker.initEngine}, so
     * checkers that don't extend {@code TaintChecker}
     * (e.g. {@code DivideByZeroChecker}, which the CWE-369
     * test runner uses) never triggered the pre-scan and
     * never benefited from the R91-2 / R92-1 result.
     * The CWE-369 goodG2B virtual-dispatch family
     * requires the pre-scan to be reachable from the
     * divide-by-zero checker, not just from the taint
     * checker family.</p>
     */
    private static final Object R92_PRESCAN_LOCK = new Object();
    private static boolean r92PrescanDone = false;

    public static Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> ensurePrescanned(
                    io.github.maijunsec.fathom.dfa.store.GlobalTACStore store) {
        synchronized (R92_PRESCAN_LOCK) {
            if (r92PrescanDone) {
                return r92Global;
            }
            r92PrescanDone = true;
            Map<TacFunction, Map<TacOperand.TacVar,
                    ConstantPropagation.ConstantValue>> result =
                    runPrescan(store);
            r92Global.putAll(result);
            return r92Global;
        }
    }

    private static Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> runPrescan(
            io.github.maijunsec.fathom.dfa.store.GlobalTACStore store) {
        if (store == null) return new LinkedHashMap<>();
        java.util.List<TacProgram> allProgs = new java.util.ArrayList<>();
        for (io.github.maijunsec.fathom.dfa.store.TUCatalogEntry tu : store.allTUs()) {
            if (tu == null) continue;
            TacProgram prog = tu.program();
            if (prog != null) allProgs.add(prog);
        }
        return computeAcrossTUs(allProgs);
    }

    /**
     * R92-3 (2026-07-23): reset the global pre-scan state
     * (used by unit tests to run multiple engine
     * invocations back-to-back without state leakage).
     */
    public static void resetForTest() {
        synchronized (R92_PRESCAN_LOCK) {
            r92PrescanDone = false;
            r92Global.clear();
        }
    }

    /**
     * R92-1 (2026-07-23): cross-TU variant. Run
     * R91-1 on every function in every program, then
     * propagate across all call sites &mdash; including
     * call sites whose callee is defined in a different
     * translation unit. The caller passes the list of
     * programs (one per registered TU); the function
     * builds a global {@code name &rarr; TacFunction}
     * index across all of them and uses it for callee
     * lookup, so a call from {@code TU A} to a function
     * defined in {@code TU B} is visible to the constant
     * propagator.
     *
     * <p>This is the foundation for the CWE-369
     * goodG2B virtual-dispatch family
     * {@code goodG2B() { data = 7; baseObject.action(data); }}
     * where the {@code data = 7} constant lives in the
     * caller's TU and the {@code 100 / data} divisor
     * lives in the callee's TU. The intra-TU R91-2 missed
     * this; R92-1 catches it.</p>
     */
    public static Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> computeAcrossTUs(
                    List<TacProgram> programs) {
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> result =
                new LinkedHashMap<>();
        if (programs == null || programs.isEmpty()) return result;
        // Step 1: R91-1 intra on every function in every TU.
        // R92-4 (2026-07-23): register every function
        // under BOTH the bare {@code name} and the
        // {@code qualifiedName}. The TAC call site uses
        // the bare name (e.g. {@code action}) as the
        // callee operand, but the function's own
        // {@code .name()} returns the namespace-qualified
        // name (e.g.
        // {@code CWE369_..._81_goodG2B::action}). The
        // 81-family virtual dispatch lands in a TU
        // named after the bucket (so a cross-TU lookup
        // must accept both names).
        Map<String, TacFunction> fnByName = new LinkedHashMap<>();
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> intra =
                new LinkedHashMap<>();
        // R269: the file-scope constants of each program, so a
        // branch on a `const` global can prune its unreachable arm.
        Map<TacFunction, ConstantPropagation.GlobalConstants> globalsByFn =
                new LinkedHashMap<>();
        // R367: the definitions by their QUALIFIED name, and the
        // classes they belong to.  A member call names the METHOD, and
        // every override of a method shares that name - so a lookup by
        // name is a lottery that hands every call site the first
        // definition of that name in the program.  The qualified index
        // lets the call be resolved to the definition its receiver's
        // class owns.
        List<TacFunction> allFunctions = new ArrayList<>();
        for (TacProgram prog : programs) {
            if (prog == null) continue;
            ConstantPropagation.GlobalConstants globals =
                    globalConstantsOf(prog);
            for (TacFunction fn : prog.functions()) {
                if (fn == null) continue;
                allFunctions.add(fn);
                fnByName.putIfAbsent(fn.name(), fn);
                String qn = fn.qualifiedName();
                if (qn != null && !qn.isEmpty()
                        && !qn.equals(fn.name())) {
                    fnByName.putIfAbsent(qn, fn);
                }
                globalsByFn.put(fn, globals);
                intra.put(fn, ConstantPropagation.analyze(fn,
                        java.util.Collections.emptyMap(), globals));
            }
        }
        Map<String, TacFunction> fnByQualifiedName =
                MemberDispatch.indexByQualifiedName(allFunctions);
        Set<String> classNames = MemberDispatch.ownerNames(fnByQualifiedName);
        // R406: the class hierarchy.  A class that does not define the
        // method INHERITS it, and the definition it inherits is the one
        // the call runs.
        ClassHierarchyIndex hierarchy =
                ClassHierarchyIndex.ofPrograms(programs);
        // R100: per-function cross-function param map.
        // Seeded empty; populated and refined by the
        // fixpoint loop below. The final value is what
        // the checker consults via
        // {@code TaintChecker#r91PropagatedView}.
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> cross =
                new LinkedHashMap<>();
        for (TacFunction fn : intra.keySet()) {
            cross.put(fn, new LinkedHashMap<>());
        }
        // R109: per-function taint-written var set. The
        // CWE-191 int64_t_fscanf pattern is
        //   data = 0LL; fscanf(stdin, "%ld", &data);
        //   badSink(data);
        // The SSA's intra result for `data` is the pre-fscanf
        // 0 (R91-1 doesn't see fscanf's write), so without
        // the taint guard the R98 cross-TU propagation would
        // hand the helper the constant 0, and the CWE-191
        // underflow check on `data - 1 < LLONG_MIN` would
        // see `0 - 1 = -1` (in range) and suppress the TP.
        // The taint-aware propagation step (a) below marks
        // the callee's parameter UNKNOWN when the caller's
        // arg name is in this set, so the helper's
        // underflow check correctly falls through to the
        // Z3 path and Z3 picks data = LLONG_MIN.
        Map<TacFunction, java.util.Set<String>> taintWrittenByFn =
                new java.util.IdentityHashMap<>();
        for (TacProgram prog : programs) {
            if (prog == null) continue;
            for (TacFunction fn : prog.functions()) {
                taintWrittenByFn.put(fn, collectTaintWrittenVars(fn));
            }
        }
        // R102: per-function return-value map. Holds
        // the conservative join of every Return in the
        // function's body. Populated alongside the
        // fixpoint and consulted by step (c) below to
        // propagate the callee's return value to the
        // caller's call target (e.g. `data = helper(data);`
        // -> caller's data is the helper's return value).
        Map<TacFunction, ConstantPropagation.ConstantValue> returnValue =
                new LinkedHashMap<>();
        for (TacFunction fn : intra.keySet()) {
            returnValue.put(fn, ConstantPropagation.ConstantValue.UNKNOWN);
        }
        // R100: fixpoint iteration. The previous R91-2
        // pre-scan did one call-site propagation pass,
        // which only handled 1-hop chains
        // (a -> badSink, a -> goodG2BSink). The CWE-190
        // 22-family is a 2-hop chain (a -> b's helper
        // -> b's sink); the previous pre-scan saw only
        // the first hop. The fixpoint iterates:
        //   (a) propagate every call site's arg to the
        //       callee's param (conservative join on
        //       multiple call sites),
        //   (b) re-run R91-1 on every function, seeding
        //       the parameters with the cross map so
        //       the forward pass now sees the propagated
        //       value rather than UNKNOWN,
        //   (c) R102: propagate the callee's return
        //       value to the caller's call target. The
        //       CWE-369 42-family goodG2B body
        //       `data = goodG2BSource(data);` was
        //       UNKNOWN at the call site (R91-1 treats
        //       Call results as UNKNOWN); with return
        //       propagation, the callee's `return data;`
        //       where data is FLOAT(2.0) makes the
        //       caller's `data` = FLOAT(2.0). The DBZ
        //       short-circuit then fires and the FP is
        //       suppressed,
        //   (d) repeat until no cross entry changes.
        // The lattice is bounded (UNKNOWN + per-int
        // values + NULL + per-string values), so
        // termination is guaranteed. We cap at 16
        // iterations as a defensive belt-and-braces.
        boolean changed = true;
        int iter = 0;
        while (changed && iter < 16) {
            changed = false;
            iter++;
            // (a) Propagate call sites.
            for (TacProgram prog : programs) {
                if (prog == null) continue;
                for (TacFunction caller : prog.functions()) {
                    if (caller == null) continue;
                    Map<TacOperand.TacVar,
                            ConstantPropagation.ConstantValue>
                            callerEnv = intra.get(caller);
                    if (callerEnv == null) continue;
                    for (TacInstruction.Call call : collectCalls(caller)) {
                        // R435: walk the Assign chain to
                        // resolve function-pointer
                        // operands (CWE-190 _44 / _65
                        // family). The TaintChecker's
                        // calleeName() returns the bare
                        // variable name (e.g. "funcPtr")
                        // for TacVar operands, which
                        // doesn't match the actual callee
                        // ("badSink"). Reuse the same
                        // resolveFunctionPointer helper
                        // that R417 wired into the
                        // TaintChecker's R5 mechanism.
                        String calleeName = calleeName(
                                call, caller);
                        if (calleeName == null) continue;
                        // R367: a member call reaches the definition
                        // its receiver's class owns; every other call
                        // reaches the one its name names.
                        List<TacFunction> callees = calleesOf(call, caller,
                                calleeName, fnByName, fnByQualifiedName,
                                classNames, hierarchy);
                        if (callees.isEmpty()) {
                            continue;
                        }
                        for (TacFunction callee : callees) {
                            Map<TacOperand.TacVar,
                                    ConstantPropagation.ConstantValue>
                                    calleeCross = cross.get(callee);
                            if (calleeCross == null) continue;
                            List<TacOperand.TacVar> params = callee.parameters();
                            for (int i = 0; i < call.arguments().size()
                                    && i < params.size(); i++) {
                                TacOperand arg = call.arguments().get(i);
                                TacOperand.TacVar param = params.get(i);
                                // R109: if the caller's arg is
                                // taint-written (e.g. fscanf
                                // wrote to data in the bad()
                                // body, the R91-1 intra result
                                // for data is the pre-taint 0),
                                // do NOT propagate the constant.
                                // Mark UNKNOWN so the callee's
                                // checkers correctly fall through
                                // to the Z3 path (Z3 then picks
                                // a value that triggers the
                                // overflow / underflow).
                                java.util.Set<String> callerTaint =
                                        taintWrittenByFn.get(caller);
                                boolean argIsTainted = arg instanceof TacOperand.TacVar
                                        && callerTaint != null
                                        && callerTaint.contains(
                                                ((TacOperand.TacVar) arg).name());
                                ConstantPropagation.ConstantValue argVal;
                                if (argIsTainted) {
                                    argVal = ConstantPropagation.ConstantValue.UNKNOWN;
                                } else if (arg instanceof TacOperand.TacConst tc) {
                                    argVal = ConstantPropagation.ConstantValue.of(
                                            tc.value());
                                } else if (arg instanceof TacOperand.TacVar tv) {
                                    argVal = lookupByNameVersion(
                                            callerEnv, tv.name(), tv.version());
                                } else {
                                    argVal = ConstantPropagation.ConstantValue.UNKNOWN;
                                }
                                ConstantPropagation.ConstantValue prev =
                                        calleeCross.getOrDefault(param,
                                                ConstantPropagation.ConstantValue.UNKNOWN);
                                ConstantPropagation.ConstantValue joined =
                                        joinConstantValues(prev, argVal);
                                if (!joined.equals(prev)) {
                                    calleeCross.put(param, joined);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            // (b) Re-run R91-1 on every function, with
            // the cross map as param seeds. We iterate
            // over all functions because a function's
            // local var values depend on its params, so
            // any change to any function's params can
            // affect its locals. The R91-1 forward pass
            // is fast (linear in IR size), so re-running
            // on every function is acceptable.
            for (TacFunction fn : intra.keySet()) {
                Map<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue>
                        paramInit = cross.get(fn);
                Map<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue>
                        newIntra = ConstantPropagation.analyze(fn, paramInit,
                        globalsByFn.get(fn));
                Map<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue>
                        oldIntra = intra.get(fn);
                if (!newIntra.equals(oldIntra)) {
                    intra.put(fn, newIntra);
                    changed = true;
                }
            }
            // (c) R102: re-derive the per-function
            // return value from the fresh intra result.
            // The CWE-369 42-family goodG2BSource body
            //   static float goodG2BSource(float data) {
            //       data = 2.0F;
            //       return data;
            //   }
            // has its `data` set to FLOAT(2.0) at the
            // return site after step (b) seeded `data`
            // with the param value (caller's FLOAT(0.0F)
            // initial). The return value's constant is
            // `data` -> FLOAT(2.0). The join over
            // multiple Return instructions is
            // conservative (any two different constants
            // -> UNKNOWN; any UNKNOWN -> UNKNOWN).
            for (TacFunction fn : intra.keySet()) {
                Map<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue>
                        fnEnv = intra.get(fn);
                if (fnEnv == null) {
                    returnValue.put(fn,
                            ConstantPropagation.ConstantValue.UNKNOWN);
                    continue;
                }
                ConstantPropagation.ConstantValue joined =
                        ConstantPropagation.ConstantValue.UNKNOWN;
                for (TacInstruction.Return ret : collectReturns(fn)) {
                    TacOperand val = ret.value();
                    ConstantPropagation.ConstantValue rv;
                    if (val instanceof TacOperand.TacConst tc) {
                        rv = ConstantPropagation.ConstantValue.of(tc.value());
                    } else if (val instanceof TacOperand.TacVar tv) {
                        rv = lookupByNameVersion(
                                fnEnv, tv.name(), tv.version());
                    } else {
                        rv = ConstantPropagation.ConstantValue.UNKNOWN;
                    }
                    joined = joinConstantValues(joined, rv);
                }
                ConstantPropagation.ConstantValue prev = returnValue.get(fn);
                if (!joined.equals(prev)) {
                    returnValue.put(fn, joined);
                    changed = true;
                }
            }
            // (d) R102: propagate the callee's return
            // value to the caller's call target. A Call
            // with target `data_N` to a callee whose
            // return value is FLOAT(2.0) makes
            // `data_N` -> FLOAT(2.0) in the caller.
            // The cross map already holds the caller's
            // callee-param values; we now add
            // call-target values to the same map so
            // step (b) re-runs R91-1 on the caller
            // with the fresh call target value.
            for (TacProgram prog : programs) {
                if (prog == null) continue;
                for (TacFunction caller : prog.functions()) {
                    if (caller == null) continue;
                    Map<TacOperand.TacVar,
                            ConstantPropagation.ConstantValue>
                            callerCross = cross.get(caller);
                    if (callerCross == null) continue;
                    for (TacInstruction.Call call : collectCalls(caller)) {
                        if (call.target() == null) continue;
                        TacOperand tgt = call.target();
                        if (!(tgt instanceof TacOperand.TacVar tv)) continue;
                        // R435: caller-aware callee name
                        // resolution (function-pointer
                        // chains)
                        String calleeName = calleeName(
                                call, caller);
                        if (calleeName == null) continue;
                        // R367: the same resolution as the parameter
                        // propagation - the definition the receiver's
                        // class owns.
                        List<TacFunction> callees = calleesOf(call, caller,
                                calleeName, fnByName, fnByQualifiedName,
                                classNames, hierarchy);
                        if (callees.isEmpty()) continue;
                        for (TacFunction callee : callees) {
                            ConstantPropagation.ConstantValue rv =
                                    returnValue.get(callee);
                            if (rv == null) continue;
                            // Multiple call sites to the same
                            // callee with different return
                            // values are conservatively joined
                            // (the callee returns different
                            // values on different paths).
                            // We join the new rv with the
                            // existing call-target entry in
                            // callerCross (if any).
                            ConstantPropagation.ConstantValue prev =
                                    lookupByNameVersion(callerCross,
                                            tv.name(), tv.version());
                            if (prev == null
                                    || prev == ConstantPropagation.ConstantValue.UNKNOWN) {
                                prev = ConstantPropagation.ConstantValue.UNKNOWN;
                            }
                            ConstantPropagation.ConstantValue joined =
                                    joinConstantValues(prev, rv);
                            if (!joined.equals(prev)) {
                                putByNameVersion(callerCross,
                                        tv.name(), tv.version(), joined);
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        // Step 3: union intra + cross-function per function,
        // with cross-function values taking precedence
        // (intra is UNKNOWN for callee params at function
        // entry; the propagated value is more precise).
        for (TacFunction fn : intra.keySet()) {
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    merged = result.computeIfAbsent(
                            fn, k -> new LinkedHashMap<>());
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    intraMap = intra.get(fn);
            if (intraMap != null) {
                for (Map.Entry<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue> e :
                        intraMap.entrySet()) {
                    merged.putIfAbsent(e.getKey(), e.getValue());
                }
            }
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    crossMap = cross.get(fn);
            if (crossMap != null) {
                for (Map.Entry<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue> e :
                        crossMap.entrySet()) {
                    // Cross-function param values take
                    // precedence over the intra result's
                    // UNKNOWN for the same param.
                    merged.put(e.getKey(), e.getValue());
                }
            }
        }
        return result;
    }

    /**
     * R99: look up a value in a per-TacVar map by
     * name+version rather than by TacVar object
     * identity. The TAC builder creates multiple
     * TacVar objects with the same name+version but
     * different types (e.g. the int-typed Assign
     * target and the short-typed call argument both
     * report as `data_2`). A direct {@code map.get(tv)}
     * misses the intra entry because the hash codes
     * differ. The name+version walk is the only
     * portable way to bridge the two views.
     */
    private static ConstantPropagation.ConstantValue lookupByNameVersion(
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env,
            String name, int version) {
        if (env == null || name == null) return ConstantPropagation.ConstantValue.UNKNOWN;
        for (Map.Entry<TacOperand.TacVar, ConstantPropagation.ConstantValue> e
                : env.entrySet()) {
            TacOperand.TacVar k = e.getKey();
            if (k.name().equals(name) && k.version() == version) {
                return e.getValue();
            }
        }
        return ConstantPropagation.ConstantValue.UNKNOWN;
    }

    /**
     * R269: the file-scope constants of one program, by name.
     *
     * <p>Only a global whose initializer is a literal constant is
     * included; every other global keeps an unknown value, so a
     * branch on it keeps both arms. A {@code volatile} global is
     * excluded as well: its value may change under the programmer's
     * feet, so its initializer does not decide a branch. This is the
     * same rule the TAC's constant branch folding applies, so the two
     * layers cannot disagree about which arm is dead.</p>
     */
    private static ConstantPropagation.GlobalConstants globalConstantsOf(
            TacProgram prog) {
        Map<String, ConstantPropagation.ConstantValue> byName =
                new LinkedHashMap<>();
        if (prog == null) return ConstantPropagation.GlobalConstants.EMPTY;
        for (TacProgram.GlobalVariable g : prog.globals()) {
            if (g == null || g.name() == null) continue;
            if (g.isVolatile()) continue;
            if (!(g.initializer() instanceof TacOperand.TacConst c)) continue;
            // R321: only the value kinds the TAC's constant branch
            // folding understands are resolved here - a number, a
            // boolean or a character.  A string literal is a
            // constant too, but it is not a value this layer can
            // fold a comparison with, and the two layers have to agree
            // on which arm is dead (see the R269 note above).  The
            // string stays in the global table for the analysis that
            // asks "is this pointer null?".
            Object value = c.value();
            if (!(value instanceof Number) && !(value instanceof Boolean)
                    && !(value instanceof Character)) {
                continue;
            }
            ConstantPropagation.ConstantValue v =
                    ConstantPropagation.ConstantValue.of(value);
            if (v != null
                    && v.kind != ConstantPropagation.ConstantValue.Kind.UNKNOWN) {
                byName.put(g.name(), v);
            }
        }
        return new ConstantPropagation.GlobalConstants(byName,
                java.util.Collections.emptySet());
    }

    /**
     * Run R91-1 (intra-procedural) on every function in
     * {@code program}, then propagate each function's
     * known constants across its call sites. The result
     * is a per-function map of (param var &rarr;
     * propagated constant value).
     *
     * <p>The returned map is the post-R91-2 view: a
     * callee's parameter that is constant at every call
     * site is reported with the (shared) constant value;
     * a callee that receives different constants at
     * different sites is reported as
     * {@link ConstantPropagation.ConstantValue#UNKNOWN}.
     * Callers' local vars are not in the result (they
     * were already in the R91-1 output).</p>
     */
    public static Map<TacFunction, Map<TacOperand.TacVar,
            ConstantPropagation.ConstantValue>> compute(
                    TacProgram program) {
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> result =
                new LinkedHashMap<>();
        if (program == null) return result;
        // Step 1: intra-procedural analysis (R91-1).
        Map<String, TacFunction> fnByName = new LinkedHashMap<>();
        Map<TacFunction, Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue>> intra =
                new LinkedHashMap<>();
        for (TacFunction fn : program.functions()) {
            fnByName.put(fn.name(), fn);
            intra.put(fn, ConstantPropagation.analyze(fn,
                    java.util.Collections.emptyMap(),
                    globalConstantsOf(program)));
        }
        // Step 2: for each function, walk its call sites
        // and propagate the caller's arg value to the
        // callee's parameter.
        for (TacFunction caller : program.functions()) {
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    callerEnv = intra.get(caller);
            for (TacInstruction.Call call :
                    collectCalls(caller)) {
                // R435: caller-aware callee name
                // resolution (function-pointer chains)
                String calleeName = calleeName(call, caller);
                if (calleeName == null) continue;
                TacFunction callee = fnByName.get(calleeName);
                if (callee == null) continue;
                // Map<paramIdx, accumulated value> for this
                // callee. Starts as UNKNOWN; each call site
                // joins its arg's constant value in.
                Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                        calleeEnv = result.computeIfAbsent(
                                callee,
                                k -> new LinkedHashMap<>());
                List<TacOperand.TacVar> params =
                        callee.parameters();
                for (int i = 0; i < call.arguments().size()
                        && i < params.size(); i++) {
                    TacOperand arg = call.arguments().get(i);
                    TacOperand.TacVar param = params.get(i);
                    // Look up the caller's arg value. Two
                    // shapes:
                    //   * a literal (TacConst) — we know the
                    //     value at the call site, fold it
                    //     directly. This handles
                    //     {@code f(5);} and
                    //     {@code g("hello");} without forcing
                    //     a single-use variable.
                    //   * a TacVar — look up its constant
                    //     value in the caller's intra map.
                    ConstantPropagation.ConstantValue argVal;
                    if (arg instanceof TacOperand.TacConst tc) {
                        argVal = ConstantPropagation.ConstantValue.of(
                                tc.value());
                    } else if (arg instanceof TacOperand.TacVar tv) {
                        argVal = callerEnv.getOrDefault(
                                tv, ConstantPropagation.ConstantValue.UNKNOWN);
                    } else {
                        argVal = ConstantPropagation.ConstantValue.UNKNOWN;
                    }
                    ConstantPropagation.ConstantValue prev =
                            calleeEnv.getOrDefault(param,
                                    ConstantPropagation.ConstantValue.UNKNOWN);
                    ConstantPropagation.ConstantValue joined =
                            joinConstantValues(prev, argVal);
                    calleeEnv.put(param, joined);
                }
            }
        }
        // Step 3: union the per-function result with the
        // intra result. The R91-3 taint integration will
        // use the unioned map (R91-1 + R91-2).
        //
        // The cross-function result ({@code result[fn]}) is
        // the precision-improving layer: for callee params
        // it carries a definite value where R91-1 (which
        // sees the param as UNKNOWN at function entry) had
        // nothing. So we use {@code putIfAbsent} from the
        // intra side to avoid overwriting the cross-function
        // value with the conservative UNKNOWN.
        for (TacFunction fn : program.functions()) {
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    merged = result.computeIfAbsent(
                            fn, k -> new LinkedHashMap<>());
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue>
                    intraMap = intra.get(fn);
            if (intraMap != null) {
                for (Map.Entry<TacOperand.TacVar,
                        ConstantPropagation.ConstantValue> e :
                        intraMap.entrySet()) {
                    merged.putIfAbsent(e.getKey(), e.getValue());
                }
            }
        }
        return result;
    }

    /**
     * Conservative join: {@code UNKNOWN} &rarr; anything
     * = anything; anything &rarr; {@code UNKNOWN} =
     * {@code UNKNOWN}; same + same = same; different
     * = {@code UNKNOWN}.
     */
    private static ConstantPropagation.ConstantValue
            joinConstantValues(
                    ConstantPropagation.ConstantValue a,
                    ConstantPropagation.ConstantValue b) {
        if (a == null || a.kind
                == ConstantPropagation.ConstantValue.Kind.UNKNOWN) {
            return b == null
                    ? ConstantPropagation.ConstantValue.UNKNOWN
                    : b;
        }
        if (b == null || b.kind
                == ConstantPropagation.ConstantValue.Kind.UNKNOWN) {
            return a;
        }
        if (a.equals(b)) return a;
        return ConstantPropagation.ConstantValue.UNKNOWN;
    }

    /** Collect every Call instruction in {@code fn} (across
     *  all basic blocks). */
    private static List<TacInstruction.Call> collectCalls(
            TacFunction fn) {
        List<TacInstruction.Call> out = new java.util.ArrayList<>();
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    out.add(c);
                }
            }
        }
        return out;
    }

    /**
     * R109: collect every variable that a taint source
     * Call writes through an {@code &var} address-of
     * argument. The set is the per-function complement
     * of the R64 taintWritten set in
     * {@code IntegerOverflowChecker}, but lives here so
     * the cross-TU propagation can mark the callee's
     * parameter UNKNOWN at the propagation site (when the
     * caller's arg is taint-written, the R91-1 intra
     * result is stale — only the pre-taint constant is
     * visible — so propagating it would lie to the
     * callee's checkers). Examples: fscanf, recv, strtoul,
     * gets, getenv, read, getc, getchar, fgetc, fgets.
     */
    private static java.util.Set<String> collectTaintWrittenVars(
            TacFunction fn) {
        java.util.Set<String> out = new java.util.HashSet<>();
        for (TacInstruction.Call call : collectCalls(fn)) {
            String nm = calleeName(call);
            if (nm == null) continue;
            String lc = nm.toLowerCase(java.util.Locale.ROOT);
            boolean isTaintSource =
                    lc.equals("fscanf") || lc.equals("scanf")
                    || lc.equals("sscanf") || lc.equals("recv")
                    || lc.equals("strtol") || lc.equals("strtoll")
                    || lc.equals("strtoul") || lc.equals("strtoull")
                    || lc.equals("atoi") || lc.equals("atol")
                    || lc.equals("atoll") || lc.equals("fgets")
                    || lc.equals("gets") || lc.equals("getenv")
                    || lc.equals("read") || lc.equals("fgetc")
                    || lc.equals("getc") || lc.equals("getchar")
                    || lc.equals("fread");
            if (!isTaintSource) continue;
            for (TacOperand arg : call.arguments()) {
                // R607: the address is a typed AddressOf constant;
                // TacAddresses yields the variable it designates.
                String addressed = TacAddresses.designatedVariable(arg);
                if (addressed != null) {
                    out.add(addressed);
                }
            }
        }
        return out;
    }

    /** R102: collect every {@link TacInstruction.Return}
     *  in {@code fn} (across all basic blocks). Used to
     *  derive the per-function return value for the
     *  R102 return-propagation step. */
    private static List<TacInstruction.Return> collectReturns(
            TacFunction fn) {
        List<TacInstruction.Return> out = new java.util.ArrayList<>();
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r) {
                    out.add(r);
                }
            }
        }
        return out;
    }

    /** R102: put a value in a per-TacVar map by
     *  name+version rather than by TacVar object
     *  identity. Mirrors {@link #lookupByNameVersion}
     *  on the write side. If an existing entry has the
     *  same name+version, it is replaced; otherwise a
     *  new entry is added. */
    private static void putByNameVersion(
            Map<TacOperand.TacVar, ConstantPropagation.ConstantValue> env,
            String name, int version,
            ConstantPropagation.ConstantValue value) {
        if (env == null || name == null) return;
        for (TacOperand.TacVar k : env.keySet()) {
            if (k.name().equals(name) && k.version() == version) {
                env.put(k, value);
                return;
            }
        }
        // No matching entry — fabricate a TacVar with
        // the requested name+version and store. The
        // TacVar's type is irrelevant for the lookup
        // by name+version (R99's identity gotcha).
        env.put(new TacOperand.TacVar(name, version, null, 0), value);
    }

    /**
     * Extract the bare callee name from a Call. TAC may
     * lower the callee to a TacVar with an SSA suffix
     * (e.g. {@code recv_0}); we strip the suffix to find
     * the function definition. The leading-underscore
     * convention (for {@code #define _recv recv}) is also
     * stripped.
     */
    private static String calleeName(TacInstruction.Call c) {
        return calleeName(c, null);
    }

    /**
     * R435 (2026-08-09): caller-aware variant of
     * {@link #calleeName(TacInstruction.Call)} that
     * resolves a function-pointer operand (TacVar) to
     * the actual function name by walking the caller's
     * Assign chain. Reuses the same
     * {@link CalleeTargets#resolveFunctionPointer} helper
     * that R417 wired into the TaintChecker's R5
     * mechanism (and the CWE-78 _65-68 family fix).
     * Before R435, the bare-TacVar branch returned the
     * variable name (e.g. "funcPtr"), which never matched
     * the actual callee ("badSink") in {@code fnByName},
     * so cross-function constant propagation silently
     * skipped the CWE-190 _44 / _65 family and 11 other
     * cross-function variants.
     */
    private static String calleeName(TacInstruction.Call c,
            TacFunction caller) {
        TacOperand op = c.function();
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s.startsWith("_") ? s.substring(1) : s;
        }
        if (op instanceof TacOperand.TacVar tv) {
            // R435: walk the Assign chain to resolve
            // function pointers. Without the caller
            // context, the old code returned the bare
            // variable name (e.g. "funcPtr"), which
            // never matches an entry in fnByName.
            if (caller != null) {
                String resolved = CalleeTargets
                        .resolveFunctionPointer(caller, tv);
                if (resolved != null) return resolved;
            }
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars()
                        .allMatch(Character::isDigit)) {
                    n = n.substring(0, idx);
                }
            }
            return n.startsWith("_") ? n.substring(1) : n;
        }
        return null;
    }

    /**
     * R367: the definitions a call site can reach.
     *
     * <p>A member call names the METHOD, and every override of a
     * method shares that name - so the name alone does not say which
     * definition runs, and a lookup by name hands every call site the
     * first definition of that name in the program. The receiver's
     * class does say: the definition that class owns is the one the
     * call reaches.</p>
     *
     * <p>When the receiver's class is not known - it came in as a
     * parameter, or the program does not name it - the call keeps the
     * answer the name gives. That answer is a lottery, but it is the
     * one the propagation had before, and narrowing is never
     * guessed.</p>
     *
     * @param call              the call site
     * @param caller            the function that makes the call
     * @param calleeName        the name the call writes
     * @param fnByName          the definitions by name
     * @param fnByQualifiedName the definitions by qualified name
     * @param classNames        the classes the program knows
     * @return the definitions the call can reach
     */
    private static List<TacFunction> calleesOf(
            TacInstruction.Call call,
            TacFunction caller,
            String calleeName,
            Map<String, TacFunction> fnByName,
            Map<String, TacFunction> fnByQualifiedName,
            Set<String> classNames,
            ClassHierarchyIndex hierarchy) {
        List<TacFunction> member = MemberDispatch.definitionsOf(
                caller, call, fnByQualifiedName, classNames::contains,
                hierarchy);
        if (!member.isEmpty()) return member;
        TacFunction byName = fnByName.get(calleeName);
        return byName == null ? List.of() : List.of(byName);
    }
}
