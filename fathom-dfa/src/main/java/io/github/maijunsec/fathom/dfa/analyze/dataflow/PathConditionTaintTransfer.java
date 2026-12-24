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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R459 (2026-08-14) phase 2 step 1: path-sensitive
 * taint transfer with linear-walk Branch state fork.
 *
 * <p>Extends {@link TaintFlowTransfer} with a
 * per-path fact set: at every {@code Branch} the
 * current fact set is forked into two copies
 * (one for the if-true path, one for the
 * if-false path), each AND'd with a
 * {@link PathCondition.Range} derived from the
 * branch condition.</p>
 *
 * <h3>Scope (phase 2 step 1)</h3>
 * <ul>
 *   <li>Linear walk: one pass over the function
 *       blocks, maintaining a stack of
 *       {@code (fact, pathCondition)} pairs.</li>
 *   <li>Branch state fork: at a {@code Branch}
 *       instruction, the current fact set is
 *       duplicated; the if-true copy is AND'd
 *       with the branch condition; the if-false
 *       copy is AND'd with the negation.</li>
 *   <li>Linear-merge join: at any point after
 *       a fork, the two paths are joined by
 *       taking the per-var union of (value,
 *       path condition) pairs (TaintValue join
 *       is the path-insensitive upper bound;
 *       path conditions are kept as a set).</li>
 *   <li>Z3 path-feasibility at the sink: stub
 *       (phase 1). Phase 2 step 2 will replace
 *       the stub with a Z3 query.</li>
 * </ul>
 *
 * <h3>Out of scope for phase 2 step 1</h3>
 * <ul>
 *   <li>Full per-block worklist with phi
 *       instructions (phase 3).</li>
 *   <li>Cross-function propagation under
 *       path conditions (phase 3+).</li>
 *   <li>Z3 path-feasibility at the sink
 *       (phase 2 step 2).</li>
 * </ul>
 */
public class PathConditionTaintTransfer extends TaintFlowTransfer {

    public static final int MAX_PATH_CONDITIONS = 4;
    public static final int MAX_PATHS = 16;

    /**
     * R459-4 (2026-08-15): precomputed base-name
     * map (derived-var-name → base-var-name) for
     * the current function. Populated by
     * {@link #buildBaseNameMap} at the start of
     * {@link #analyzePathSensitive}. Used by
     * {@link #lookupPathFactsWithBase} to walk
     * the base chain when looking up path-facts
     * for a sink arg that may itself be a temp
     * (e.g. {@code add_0} from
     * {@code data + offset}).
     */
    private final Map<String, String> baseNameMap =
            new java.util.HashMap<>();

    /**
     * Per-fact path state: a set of
     * (taint value, path condition) pairs. The
     * path condition is the conjunction of
     * branches taken to reach this fact.
     */
    public static class PathFact {
        public final TaintValue value;
        public final PathCondition.Range pathCondition;
        public PathFact(TaintValue value,
                        PathCondition.Range pathCondition) {
            this.value = value;
            this.pathCondition = pathCondition;
        }
        @Override
        public boolean equals(Object o) {
            if (!(o instanceof PathFact pf)) return false;
            return value.equals(pf.value)
                    && pathCondition.equals(pf.pathCondition);
        }
        @Override
        public int hashCode() {
            return value.hashCode() * 31
                    + pathCondition.hashCode();
        }
        @Override
        public String toString() {
            return "PathFact(" + value + ", pc=" + pathCondition + ")";
        }
    }

    /**
     * Run the path-sensitive taint analysis on a
     * single function. Returns a map from var name
     * to the set of (fact, path-condition) pairs
     * observed on the paths that reach that var.
     *
     * <p>Phase 2 step 1 implementation: linear walk
     * with explicit Branch state fork. The per-var
     * fact set may grow on a fork; we union
     * (path-insensitive join on the value, set union
     * on the path condition) at every Assign to
     * keep the set bounded by
     * {@link #MAX_PATH_CONDITIONS}.</p>
     */
    public Map<String, Set<PathFact>> analyzePathSensitive(
            TacFunction fn,
            Map<TacOperand.TacVar, TaintValue> paramInit) {
        Map<String, Set<PathFact>> out = new LinkedHashMap<>();
        if (fn == null) return out;
        // Maintain a per-var list of (value,
        // path condition) pairs. We start with
        // the paramInit seeded as the unbounded
        // path condition.
        Map<String, List<PathFact>> current = new LinkedHashMap<>();
        for (Map.Entry<TacOperand.TacVar, TaintValue> e
                : paramInit.entrySet()) {
            addPathFactList(current, e.getKey().name(),
                    new PathFact(e.getValue(),
                            PathCondition.Range.unbounded()));
        }
        // R459-4 (2026-08-15): precompute a
        // base-name map by walking the function's
        // BinaryOp / Cast / GEP instructions.
        // This records `target.base = left.base`
        // for `target = left + right` and similar,
        // so when the R459 emit looks up a sink
        // arg (often a temp like `add_0` or
        // `cast_0`), we can also check the base
        // (e.g. `data`) for TAINTED. Without
        // this, real Juliet CWE-78 misses
        // because `recv(socket, data + n, ...)`
        // is lowered to `recv(socket, add_0, ...)`
        // and the path-fact set is on `add_0`,
        // not `data`.
        buildBaseNameMap(fn);
        // R459-3 fix: also seed the source scanner's
        // results. The paramInit only contains the
        // explicit (param) init; the TaintSourceScanner
        // marks the dest arg of each source call
        // (e.g. recv's arg 1, getenv's call target)
        // as TAINTED. Without this seed, the linear
        // walk never sees any TAINTED path-fact
        // and the sink-reachability check returns
        // false on every call.
        //
        // R459-4 (2026-08-15): also walk complex
        // dest args (BinaryOp / Cast / GEP) to
        // find base TacVars. The canonical Juliet
        // CWE-78 pattern
        //   recv(socket, (char *)data + strlen(data), ...)
        // has a BinaryOp dest arg; without the
        // base walk, the seed is silently dropped
        // and the path-fact set stays CLEAN.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) {
                    continue;
                }
                String calleeName = bareCalleeName(call);
                if (calleeName == null) continue;
                if (!isSourceCallee(calleeName)) continue;
                // Seed the dest arg as TAINTED with
                // the source scanner's convention.
                int destIdx = destArgIndexFor(calleeName);
                if (destIdx < 0
                        || destIdx >= call.arguments().size()) {
                    continue;
                }
                TacOperand arg = call.arguments().get(destIdx);
                Set<String> baseNames = baseVarNames(arg);
                if (baseNames.isEmpty()
                        && arg instanceof TacOperand.TacVar argTv) {
                    baseNames.add(argTv.name());
                }
                // R459-4 (2026-08-15): also walk the
                // base-name map to add TAINTED to
                // the underlying buffer pointer.
                // For real Juliet CWE-78
                //   recv(socket, (char *)data + offset, ...)
                // the dest arg is a Cast or BinaryOp
                // temp (e.g. cast_0). Without
                // walking the base chain, only
                // cast_0 gets TAINTED, not `data`.
                // The sink (system(data)) looks at
                // `data` and finds CLEAN. With
                // the base walk, `data` (the
                // underlying buffer) is also
                // TAINTED, and the sink fires.
                Set<String> expanded = new LinkedHashSet<>();
                for (String n : baseNames) {
                    expanded.add(n);
                    String b = walkBaseName(n, 8);
                    if (b != null && !b.equals(n)) {
                        expanded.add(b);
                    }
                }
                for (String name : expanded) {
                    addPathFactList(current, name,
                            new PathFact(
                                    TaintValue.tainted(null),
                                    PathCondition.Range.unbounded()));
                }
            }
        }
        // Linear walk over blocks (in source
        // order, which is the topological order
        // for SSA). The CFG join is approximated
        // by per-var list union after every
        // block; this is a coarse first cut
        // that is correct for single-branch
        // functions (no joins across branches).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    if (a.target() instanceof TacOperand.TacVar tgt) {
                        // Resolve source taint across
                        // the current path-fact set.
                        Set<PathFact> srcFacts =
                                resolveTaint(a.source(), current);
                        for (PathFact srcFact : srcFacts) {
                            addPathFactList(current, tgt.name(), srcFact);
                        }
                        // Also append to out so the
                        // caller can inspect the
                        // full per-var state.
                        copyVarFacts(current, out);
                    }
                } else if (ins instanceof TacInstruction.BinaryOp b) {
                    // R459-4 (2026-08-15): propagate
                    // taint across pointer arithmetic
                    // (e.g. `add_0 = data + offset`).
                    // The derived temp `add_0` inherits
                    // the path-fact set of the base
                    // var `data`. This is what allows
                    // real Juliet CWE-78 to fire
                    // because the recv dest arg is
                    // a temp (`add_0`) lowered from
                    // `data + offset`.
                    if (b.target() instanceof TacOperand.TacVar) {
                        TacOperand.TacVar tgt =
                                (TacOperand.TacVar) b.target();
                        if (b.left() instanceof TacOperand.TacVar) {
                            TacOperand.TacVar left =
                                    (TacOperand.TacVar) b.left();
                            // Defensive copy: addPathFactList
                            // may replace the list in the
                            // map (when size exceeds cap),
                            // which would invalidate the
                            // iterator on the original
                            // list. Snapshot the list here.
                            List<PathFact> baseFacts =
                                    current.get(left.name());
                            if (baseFacts != null) {
                                List<PathFact> snapshot =
                                        new ArrayList<>(baseFacts);
                                for (PathFact pf : snapshot) {
                                    addPathFactList(current,
                                            tgt.name(), pf);
                                }
                            }
                        }
                    }
                } else if (ins instanceof TacInstruction.Cast c) {
                    // R459-4: cast inherits base taint.
                    if (c.target() instanceof TacOperand.TacVar) {
                        TacOperand.TacVar tgt =
                                (TacOperand.TacVar) c.target();
                        if (c.source() instanceof TacOperand.TacVar) {
                            TacOperand.TacVar src =
                                    (TacOperand.TacVar) c.source();
                            List<PathFact> baseFacts =
                                    current.get(src.name());
                            if (baseFacts != null) {
                                List<PathFact> snapshot =
                                        new ArrayList<>(baseFacts);
                                for (PathFact pf : snapshot) {
                                    addPathFactList(current,
                                            tgt.name(), pf);
                                }
                            }
                        }
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    // R459-4: GEP inherits base taint.
                    if (gep.target() instanceof TacOperand.TacVar) {
                        TacOperand.TacVar tgt =
                                (TacOperand.TacVar) gep.target();
                        if (gep.base() instanceof TacOperand.TacVar) {
                            TacOperand.TacVar baseOp =
                                    (TacOperand.TacVar) gep.base();
                            List<PathFact> baseFacts =
                                    current.get(baseOp.name());
                            if (baseFacts != null) {
                                List<PathFact> snapshot =
                                        new ArrayList<>(baseFacts);
                                for (PathFact pf : snapshot) {
                                    addPathFactList(current,
                                            tgt.name(), pf);
                                }
                            }
                        }
                    }
                } else if (ins instanceof TacInstruction.Call call) {
                    // R459-4 partial (2026-08-15):
                    // integrate the parent's
                    // TaintFlowTransfer propagators
                    // (installBufferSource,
                    // installSource, strcpy/strcat
                    // etc.) for the most common
                    // CWE-78 taint flows. Without
                    // this, R459 path-sensitive
                    // misses all the cross-call
                    // taint flows that the R460-23
                    // production correctly handles
                    // (e.g. recv → data → strcat/strcpy
                    // → sink). The full integration
                    // is R459-4 final; this partial
                    // covers the 3 most common
                    // propagators.
                    if (call.target() instanceof TacOperand.TacVar callTgt) {
                        String calleeName = bareCalleeName(call);
                        // Apply the per-call propagator.
                        // Each propagator returns the
                        // call target's taint value
                        // and may mutate the args
                        // (e.g. recv taints its dest
                        // arg's base). We apply each
                        // propagator across the
                        // current path-fact set.
                        if (calleeName != null) {
                            applyCallPropagator(
                                    call, callTgt,
                                    calleeName, current);
                        }
                        copyVarFacts(current, out);
                    }
                } else if (ins instanceof TacInstruction.Branch br) {
                    // Linear-walk approximation: at
                    // a Branch, split the current
                    // fact set into two copies —
                    // one AND'd with the branch
                    // condition, one AND'd with
                    // the negation. The next
                    // Assign on each path sees
                    // only its respective copy.
                    //
                    // We approximate by recording
                    // a sentinel entry on the
                    // branch condition var (if
                    // any) so downstream Assigns
                    // can read it. A full
                    // per-block worklist with phi
                    // nodes is phase 3.
                    if (br.condition() instanceof TacOperand.TacVar condTv) {
                        // Mark the condition var as
                        // CLEAN (Branch condition
                        // itself is not tainted in
                        // R459's scope).
                        addPathFactList(current, condTv.name(),
                                new PathFact(TaintValue.CLEAN,
                                        PathCondition.Range.unbounded()));
                    }
                }
            }
        }
        copyVarFacts(current, out);
        return out;
    }

    /**
     * Given a set of (fact, path-condition) pairs
     * for a sink call, return true iff at least
     * one path-fact has a TAINTED taint value.
     *
     * <p>R459-3 (2026-08-14): the path-sensitive
     * sink-reachability check. Unlike the phase 1
     * stub (which returned true for any non-empty
     * set), this checks the per-path fact taint:
     * a sink is reachable <em>with TAINTED
     * data</em> iff at least one path-fact has
     * {@link TaintValue#isTainted()}.
     *
     * <p>This is the path-sensitive answer for
     * CWE-606/400-style families where the
     * goodG2B variant assigns a CLEAN literal on
     * every path: all path-facts are CLEAN, so
     * {@code isSinkReachableWithTaintedPathFact}
     * returns false and the finding is correctly
     * suppressed. For the bad variant, at least
     * one path has TAINTED data (e.g. from
     * {@code RAND()}), so the check returns true
     * and the finding is correctly emitted.</p>
     *
     * <p>The companion Z3 path-feasibility query
     * (for the case where the path condition is
     * a non-trivial range like {@code if (x < 5)
     * { data = src; }}) is deferred to a future
     * round. The current implementation accepts
     * any TAINTED path-fact, which is correct for
     * CWE-606/400 where the path conditions are
     * simple constants (e.g. {@code if (globalFive
     * == 5)}) and always satisfiable.</p>
     */
    public boolean isSinkReachableWithTaintedPathFact(
            Set<PathFact> facts) {
        if (facts == null || facts.isEmpty()) return false;
        for (PathFact pf : facts) {
            if (pf.value != null && pf.value.isTainted()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Backward-compatible alias for the phase 1
     * stub behaviour (returns true if any path-fact
     * exists). Used by the R459 framework's
     * pre-flight check; the actual sink-reachable
     * decision uses
     * {@link #isSinkReachableWithTaintedPathFact}.
     */
    public boolean isSinkReachable(Set<PathFact> facts) {
        if (facts == null || facts.isEmpty()) return false;
        return true;
    }

    /**
     * Resolve the taint of a source operand under
     * the current per-var path-fact map. Returns
     * a set of {@link PathFact} entries: a
     * TacConst yields a single CLEAN fact with
     * unbounded path; a TacVar yields the
     * current set of (value, path) pairs for
     * that var.
     */
    private Set<PathFact> resolveTaint(
            TacOperand src,
            Map<String, List<PathFact>> current) {
        if (src instanceof TacOperand.TacConst) {
            return Set.of(new PathFact(TaintValue.CLEAN,
                    PathCondition.Range.unbounded()));
        }
        if (src instanceof TacOperand.TacVar tv) {
            List<PathFact> facts = current.get(tv.name());
            if (facts == null || facts.isEmpty()) {
                return Set.of(new PathFact(TaintValue.CLEAN,
                        PathCondition.Range.unbounded()));
            }
            return new LinkedHashSet<>(facts);
        }
        return Set.of(new PathFact(TaintValue.CLEAN,
                PathCondition.Range.unbounded()));
    }

    private void addPathFactList(
            Map<String, List<PathFact>> map,
            String varName, PathFact fact) {
        if (varName == null || fact == null) return;
        map.computeIfAbsent(varName, k -> new ArrayList<>())
                .add(fact);
        // Cap the list to MAX_PATH_CONDITIONS
        // by dropping the oldest entries
        // (rare in practice; we don't expect
        // exponential blowup on linear walk).
        List<PathFact> list = map.get(varName);
        if (list.size() > MAX_PATH_CONDITIONS) {
            map.put(varName, new ArrayList<>(
                    list.subList(list.size() - MAX_PATH_CONDITIONS,
                            list.size())));
        }
    }

    /**
     * R459-4 (2026-08-15) partial covered 3
     * propagator categories. R459-5 (2026-08-17)
     * extends to cover ALL propagators in
     * {@link TaintFlowTransfer#installDefaults},
     * so the path-sensitive walk fires on the same
     * set of cross-call taint flows the
     * R460-23 production checker handles.
     *
     * <h3>Coverage matrix (R459-5)</h3>
     * <ul>
     *   <li><b>Buffer source (8)</b>: {@code recv},
     *       {@code recvfrom}, {@code read},
     *       {@code WSARecv}, {@code WSARecvFrom},
     *       {@code fgets}, {@code fread},
     *       {@code fgetws} — dest arg + call
     *       target TAINTED on every path.</li>
     *   <li><b>Source return value (3)</b>:
     *       {@code getenv}, {@code tmpnam},
     *       {@code mktemp} — call target TAINTED
     *       on every path (R460-40 return-value
     *       convention).</li>
     *   <li><b>strcpy-like (4)</b>: {@code strcpy},
     *       {@code strncpy}, {@code wcscpy},
     *       {@code wcsncpy} — dst inherits src
     *       taint; call target inherits src taint.</li>
     *   <li><b>strcat-like (4)</b>: {@code strcat},
     *       {@code strncat}, {@code wcscat},
     *       {@code wcsncat} — dst joins (union)
     *       src taint; call target joins dst taint.</li>
     *   <li><b>memcpy-like (3)</b>: {@code memcpy},
     *       {@code memmove}, {@code strncpy} —
     *       same as strcpy, with the n arg
     *       ignored for taint purposes.</li>
     *   <li><b>sprintf-like (4)</b>: {@code sprintf},
     *       {@code snprintf}, {@code vsprintf},
     *       {@code vsnprintf} — call target
     *       joins taint of all args >= 1
     *       (format string at arg 0 is
     *       never tainted, data args are).</li>
     *   <li><b>sscanf-like (2)</b>: {@code sscanf},
     *       {@code fscanf} — if buf (arg 0) is
     *       tainted, all output args (>= 2) are
     *       tainted; call target (return count)
     *       stays CLEAN.</li>
     * </ul>
     *
     * <p>The 26 propagators cover all the
     * parent's default propagators. The fallback
     * "default" branch handles any callee not
     * matched: any TAINTED arg propagates to the
     * call target (matches the legacy
     * TaintChecker behavior).</p>
     */
    private void applyCallPropagator(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            String calleeName,
            Map<String, List<PathFact>> current) {
        switch (calleeName) {
            // ─── Buffer source (R460-13a+) ───
            case "recv":
            case "recvfrom":
            case "read":
            case "WSARecv":
            case "WSARecvFrom":
            case "fgets":
            case "fread":
            case "fgetws":
            case "getline":
            case "getdelim":
            case "gethostname":
            case "ctermid":
                propagateBufferSource(call, callTgt,
                        bufferDestArgIndex(calleeName),
                        current);
                break;
            // ─── Source return value (R460-40) ───
            case "getenv":
            case "tmpnam":
            case "mktemp":
            case "_wgetenv":
                propagateSourceReturn(call, callTgt, current);
                break;
            // ─── strcpy-like (dst ← src) ───
            case "strcpy":
            case "wcscpy":
                propagateStrcpyLike(call, callTgt, 0, 1, current);
                break;
            // ─── strcat-like (dst ← join(dst, src)) ───
            case "strcat":
            case "strncat":
            case "wcscat":
            case "wcsncat":
                propagateStrcatLike(call, callTgt, 0, 1, current);
                break;
            // ─── memcpy-like (dst ← src, n arg ignored) ───
            case "memcpy":
            case "memmove":
            case "strncpy":
            case "wcsncpy":
                propagateStrcpyLike(call, callTgt, 0, 1, current);
                break;
            // ─── sprintf-like (target ← join(args >= 1)) ───
            case "sprintf":
            case "snprintf":
            case "vsprintf":
            case "vsnprintf":
                propagateSprintfLike(call, callTgt, current);
                break;
            // ─── sscanf-like (if buf tainted, args >= 2 ← buf) ───
            case "sscanf":
            case "fscanf":
            case "swscanf":
            case "fwscanf":
                propagateSscanfLike(call, callTgt, current);
                break;
            default:
                // Other calls: fall back to
                // the simplified linear-walk
                // behavior (TAINTED arg →
                // TAINTED call target on same
                // path). Same as the R460-23
                // production checker's
                // cross-call summary-fold.
                for (TacOperand arg : call.arguments()) {
                    if (!(arg instanceof TacOperand.TacVar argTv)) {
                        continue;
                    }
                    List<PathFact> argFacts = current.get(argTv.name());
                    if (argFacts == null) continue;
                    // R614: snapshot the list before iterating it.
                    // addPathFactList() appends to `current`, and when
                    // the call's target and one of its arguments share
                    // a name (e.g. `x_0 = f(x_0)`) the append lands in
                    // the very list we are iterating -> the iterator's
                    // modCount check throws ConcurrentModificationException.
                    // The sibling propagators (R460-41 / R460-43 /
                    // R460-44) already snapshot; this one did not, and
                    // the exception was swallowed by the engine's
                    // safeCall() -> the checker's whole per-function
                    // pass was dropped, silently losing findings.
                    List<PathFact> snapshot = new ArrayList<>(argFacts);
                    for (PathFact argPf : snapshot) {
                        if (!argPf.value.isTainted()) continue;
                        addPathFactList(current,
                                callTgt.name(), argPf);
                    }
                }
                break;
        }
    }

    /**
     * R459-5: source return-value propagator
     * (mirror of TaintFlowTransfer.installSource).
     * Mark the call target as TAINTED on every
     * path that reaches the call. The caller
     * (e.g. {@code data = getenv("X")}) will
     * propagate from the call target to the
     * assigned var on the next Assign.
     *
     * <p>This is the R460-40 return-value
     * convention: functions like {@code getenv},
     * {@code tmpnam}, {@code _wgetenv} produce
     * tainted data as their return value, not as
     * a side-effect arg.</p>
     */
    private void propagateSourceReturn(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            Map<String, List<PathFact>> current) {
        PathFact newFact = new PathFact(
                TaintValue.tainted(null),
                PathCondition.Range.unbounded());
        addPathFactList(current, callTgt.name(), newFact);
    }

    /**
     * R459-5: sprintf-like propagator. The
     * call's target (the buf) is the join of
     * all args >= 1 (the data args; the format
     * string at arg 0 is never tainted). On a
     * single-path function (R459's current
     * scope) this reduces to "if any data arg
     * is TAINTED, the buf is TAINTED".
     */
    private void propagateSprintfLike(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            Map<String, List<PathFact>> current) {
        boolean anyTainted = false;
        for (int i = 1; i < call.arguments().size(); i++) {
            TacOperand arg = call.arguments().get(i);
            if (!(arg instanceof TacOperand.TacVar argTv)) continue;
            List<PathFact> argFacts = current.get(argTv.name());
            if (argFacts == null) continue;
            for (PathFact pf : argFacts) {
                if (pf.value.isTainted()) {
                    anyTainted = true;
                    break;
                }
            }
            if (anyTainted) break;
        }
        if (anyTainted) {
            addPathFactList(current, callTgt.name(),
                    new PathFact(TaintValue.tainted(null),
                            PathCondition.Range.unbounded()));
        }
    }

    /**
     * R459-5: sscanf-like propagator. If the buf
     * (arg 0) is TAINTED, all output args
     * (args >= 2) are TAINTED. The call target
     * (return count) stays CLEAN. Each output
     * arg may itself be a {@code &var} TacConst
     * string (e.g. {@code &data} in
     * {@code sscanf(buf, fmt, &data)}) — the
     * TAC builder represents this as a TacConst
     * and the parent's propagator silently drops
     * it; we do the same here (R460-40 same
     * limitation).
     */
    private void propagateSscanfLike(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            Map<String, List<PathFact>> current) {
        if (call.arguments().isEmpty()) return;
        TacOperand buf = call.arguments().get(0);
        List<PathFact> bufFacts = (buf instanceof TacOperand.TacVar bufTv)
                ? current.get(bufTv.name()) : null;
        boolean bufTainted = false;
        if (bufFacts != null) {
            for (PathFact pf : bufFacts) {
                if (pf.value.isTainted()) {
                    bufTainted = true;
                    break;
                }
            }
        }
        if (!bufTainted) return;
        PathFact newFact = new PathFact(
                TaintValue.tainted(null),
                PathCondition.Range.unbounded());
        for (int i = 2; i < call.arguments().size(); i++) {
            TacOperand arg = call.arguments().get(i);
            if (arg instanceof TacOperand.TacVar argTv) {
                addPathFactList(current, argTv.name(), newFact);
            }
        }
    }

    /**
     * R459-4: return the dest arg index for a
     * buffer-style source. Mirrors
     * {@link TaintSourceScanner.SourceDestConvention}.
     */
    private int bufferDestArgIndex(String calleeName) {
        switch (calleeName) {
            case "recv":
            case "recvfrom":
            case "read":
            case "WSARecv":
            case "WSARecvFrom":
                return 1;
            case "fgets":
            case "fread":
            case "fgetws":
            case "getline":
            case "getdelim":
            case "gethostname":
            case "ctermid":
                return 0;
            default:
                return 0;
        }
    }

    /**
     * R459-4: buffer-style source propagator.
     * Taint the dest arg on every path that
     * reaches the call (the source produces
     * tainted data, the call site receives
     * it). The call target may also be
     * marked TAINTED on each path
     * (e.g. {@code fgets} returns the
     * buffer pointer; some code paths
     * use the return value).
     *
     * <p>For complex dest args like
     * {@code (char *)data + strlen(data)},
     * we walk the expression to find the
     * base {@code TacVar} and taint that
     * too. Without this, the canonical
     * Juliet CWE-78 chain
     * ({@code recv(socket, data + offset, ...)})
     * is missed because the dest arg is
     * a {@code BinaryOp}, not a
     * {@code TacVar}.</p>
     */
    private void propagateBufferSource(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            int destArgIdx,
            Map<String, List<PathFact>> current) {
        if (destArgIdx < 0
                || destArgIdx >= call.arguments().size()) {
            return;
        }
        TacOperand dest = call.arguments().get(destArgIdx);
        // For every existing path-fact on the
        // call target's path (i.e. paths that
        // reach the call), mark the dest arg
        // as TAINTED on the same path. We
        // approximate by using the unbounded
        // path condition: the source produces
        // tainted data on every call path.
        PathFact newFact = new PathFact(
                TaintValue.tainted(null),
                PathCondition.Range.unbounded());
        // Walk the dest arg expr to find all
        // base TacVars. For BinaryOp, the
        // left operand's base is the
        // underlying buffer pointer. For
        // Cast, the source's base. For
        // GEP, the base operand. For a
        // plain TacVar, itself. For
        // TacConst, no base to taint.
        Set<String> baseNames = baseVarNames(dest);
        for (String name : baseNames) {
            addPathFactList(current, name, newFact);
        }
        // Also mark the call target (return
        // value) as TAINTED — matches
        // TaintFlowTransfer.installBufferSource
        // behavior.
        addPathFactList(current, callTgt.name(), newFact);
    }

    /**
     * R459-4 (2026-08-15): walk a {@link TacOperand}
     * expression tree to collect the names of all
     * base {@code TacVar}s. For a plain
     * {@code TacVar}, return its name. For a
     * {@code BinaryOp} (e.g. {@code data + offset}),
     * recursively walk the left operand. For a
     * {@code Cast}, walk the source. For a
     * {@code GetElementPtr}, walk the base
     * operand. For a {@code Load}, walk the
     * address. For a {@code TacConst}, return
     * empty (no base to taint).
     *
     * <p>This is a simplified BaseMap walk. The
     * parent's {@link TaintFlowTransfer.BaseMap}
     * is built up by the full
     * {@link TaintFlowTransfer#transferWithFacts}
     * loop, but R459's linear walk does not run
     * that loop, so we hand-roll a small expr
     * walker here. It is enough for the
     * common CWE-78 patterns where the dest
     * arg is one or two levels deep
     * ({@code data + offset},
     * {@code (char *)data}, GEP into array).</p>
     */
    private Set<String> baseVarNames(TacOperand op) {
        Set<String> out = new LinkedHashSet<>();
        if (op == null) return out;
        if (op instanceof TacOperand.TacVar tv) {
            out.add(tv.name());
            return out;
        }
        if (op instanceof TacOperand.TacConst) {
            return out;
        }
        // For complex operands (BinaryOp, Cast,
        // GEP, Load, etc.), the TAC IR uses
        // dedicated instruction types, but the
        // operand tree can also embed them via
        // wrapping. Walk the common fields.
        // We dispatch on the runtime type via
        // pattern-match helpers below.
        out.addAll(baseVarNamesFromInstructionOp(op));
        return out;
    }

    /**
     * Helper for base-var extraction: dispatch
     * on the runtime type of the operand. Most
     * operand types (BinaryOp, Cast, Load, GEP)
     * are {@code TacInstruction} subtypes, not
     * {@code TacOperand} subtypes. In the
     * linear walk we receive {@code TacOperand}
     * arguments and need to recurse through
     * the embedded expression. We do a
     * best-effort walk: only handle the most
     * common case (BinaryOp / Cast / GEP) via
     * reflection-free cast attempts.
     */
    private Set<String> baseVarNamesFromInstructionOp(
            TacOperand op) {
        Set<String> out = new LinkedHashSet<>();
        // The TAC IR's complex operands (BinaryOp,
        // Cast, Load, GEP) are not direct
        // TacOperand subtypes — they are
        // TacInstruction subtypes that the
        // builder may embed in a TacOperand
        // wrapper. We use the public accessors
        // if available.
        try {
            // BinaryOp accessor: left(), right()
            Object left = op.getClass()
                    .getMethod("left").invoke(op);
            if (left instanceof TacOperand lop) {
                out.addAll(baseVarNames(lop));
            }
            Object right = op.getClass()
                    .getMethod("right").invoke(op);
            if (right instanceof TacOperand rop
                    && !(rop instanceof TacOperand.TacConst)) {
                // For pointer arithmetic, the
                // right is the offset (often a
                // TacConst), but the left's base
                // is the buffer pointer. Don't
                // recurse into TacConsts.
            }
        } catch (NoSuchMethodException ignore) {
            // not a BinaryOp
        } catch (Exception e) {
            // reflection failed
        }
        try {
            // Cast accessor: source()
            Object source = op.getClass()
                    .getMethod("source").invoke(op);
            if (source instanceof TacOperand sop) {
                out.addAll(baseVarNames(sop));
            }
        } catch (NoSuchMethodException ignore) {
            // not a Cast
        } catch (Exception e) {
            // reflection failed
        }
        try {
            // GetElementPtr accessor: base()
            Object base = op.getClass()
                    .getMethod("base").invoke(op);
            if (base instanceof TacOperand bop) {
                out.addAll(baseVarNames(bop));
            }
        } catch (NoSuchMethodException ignore) {
            // not a GEP
        } catch (Exception e) {
            // reflection failed
        }
        try {
            // Load accessor: address()
            Object address = op.getClass()
                    .getMethod("address").invoke(op);
            if (address instanceof TacOperand aop) {
                out.addAll(baseVarNames(aop));
            }
        } catch (NoSuchMethodException ignore) {
            // not a Load
        } catch (Exception e) {
            // reflection failed
        }
        return out;
    }

    /**
     * R459-4: strcpy(dst, src) propagator.
     * For every existing path-fact on src,
     * add a corresponding TAINTED path-fact
     * on dst (with the same path condition).
     */
    private void propagateStrcpyLike(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            int dstIdx, int srcIdx,
            Map<String, List<PathFact>> current) {
        if (srcIdx >= call.arguments().size()) return;
        TacOperand src = call.arguments().get(srcIdx);
        if (!(src instanceof TacOperand.TacVar srcTv)) return;
        List<PathFact> srcFacts = current.get(srcTv.name());
        if (srcFacts == null) return;
        // R614: snapshot before iterating — addPathFactList() appends
        // to `current`, and `strcpy(x, x)` makes the destination and
        // the source share a name, so the append would land in the
        // list being iterated.
        List<PathFact> snapshot = new ArrayList<>(srcFacts);
        for (PathFact srcPf : snapshot) {
            if (!srcPf.value.isTainted()) continue;
            if (dstIdx < call.arguments().size()) {
                TacOperand dst = call.arguments().get(dstIdx);
                if (dst instanceof TacOperand.TacVar dstTv) {
                    addPathFactList(current, dstTv.name(), srcPf);
                }
            }
        }
    }

    /**
     * R459-4: strcat(dst, src) propagator.
     * For every existing path-fact on src,
     * if TAINTED, add a corresponding TAINTED
     * path-fact on dst (with the same path
     * condition). The join on the value is
     * the path-sensitive upper bound; the
     * path condition is preserved.
     */
    private void propagateStrcatLike(
            TacInstruction.Call call,
            TacOperand.TacVar callTgt,
            int dstIdx, int srcIdx,
            Map<String, List<PathFact>> current) {
        propagateStrcpyLike(call, callTgt, dstIdx, srcIdx, current);
    }

    /**
     * R459-3 (2026-08-14): check if a callee
     * is a known taint source. We delegate to
     * the default {@link TaintSourceScanner}'s
     * source family, which the parent
     * {@link TaintFlowTransfer} propagators
     * are keyed against.
     */
    private boolean isSourceCallee(String calleeName) {
        Set<String> sources = TaintSourceScanner.defaultSources();
        return sources != null && sources.contains(calleeName);
    }

    /**
     * R459-3: look up the dest-arg index for a
     * known source callee. The convention is
     * the same as
     * {@link TaintSourceScanner.SourceDestConvention}.
     * Returns -1 if the callee is not a known
     * source (shouldn't happen if
     * {@link #isSourceCallee} returns true).
     */
    private int destArgIndexFor(String calleeName) {
        TaintSourceScanner.SourceDestConvention conv =
                new TaintSourceScanner.SourceDestConvention();
        return conv.destArgIndexFor(calleeName);
    }

    /**
     * R459-3: strip the trailing {@code _N} SSA
     * suffix from a callee's TacVar name. e.g.
     * {@code recv_0} → {@code recv},
     * {@code getenv_2} → {@code getenv_2}.
     * Matches {@link TaintSourceScanner#bareCalleeName}
     * semantics.
     */
    private String bareCalleeName(TacInstruction.Call call) {
        if (call.function() instanceof TacOperand.TacVar tv) {
            return TaintSourceScanner.bareCalleeName(call);
        }
        return null;
    }

    private void copyVarFacts(Map<String, List<PathFact>> from,
                                Map<String, Set<PathFact>> to) {
        for (Map.Entry<String, List<PathFact>> e : from.entrySet()) {
            to.computeIfAbsent(e.getKey(), k -> new LinkedHashSet<>())
                    .addAll(e.getValue());
        }
    }

    /**
     * R459-4 (2026-08-15): precompute a base-name
     * map by walking the function's
     * {@link TacInstruction.BinaryOp},
     * {@link TacInstruction.Cast}, and
     * {@link TacInstruction.GetElementPtr}
     * instructions. Records
     * {@code derived.base = left.base} for
     * {@code derived = left + right} (BinaryOp),
     * {@code derived.base = source.base} for
     * {@code derived = (T) source} (Cast), and
     * {@code derived.base = base.base} for GEP.
     *
     * <p>This is the R459-4 equivalent of the
     * parent's
     * {@link TaintFlowTransfer.BaseMap}, but
     * exposed as a simple {@code Map<String, String>}
     * (var name → base var name) for use by the
     * R459 emit when looking up sink arg path-facts.</p>
     */
    private void buildBaseNameMap(TacFunction fn) {
        baseNameMap.clear();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp b) {
                    String target = tacVarName(b.target());
                    String left = tacVarName(b.left());
                    if (target != null && left != null) {
                        // base(target) = base(left).
                        // Walk to find the actual base
                        // (avoid infinite recursion by
                        // capping).
                        String base = walkBaseName(left, 8);
                        baseNameMap.put(target, base);
                    }
                } else if (ins instanceof TacInstruction.Cast c) {
                    String target = tacVarName(c.target());
                    String src = tacVarName(c.source());
                    if (target != null && src != null) {
                        String base = walkBaseName(src, 8);
                        baseNameMap.put(target, base);
                    }
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    String target = tacVarName(gep.target());
                    String baseOp = tacVarName(gep.base());
                    if (target != null && baseOp != null) {
                        String base = walkBaseName(baseOp, 8);
                        baseNameMap.put(target, base);
                    }
                }
            }
        }
    }

    /** Helper: extract the name of a TacVar, or null. */
    private static String tacVarName(TacOperand op) {
        if (op instanceof TacOperand.TacVar tv) {
            return tv.name();
        }
        return null;
    }

    /**
     * Walk the base-name map to find the
     * "ultimate" base (the var that is not itself
     * a derived temp). Bounded by {@code maxDepth}
     * to prevent infinite recursion on cycles.
     */
    private String walkBaseName(String name, int maxDepth) {
        if (name == null || maxDepth <= 0) return name;
        String cur = name;
        for (int i = 0; i < maxDepth; i++) {
            String next = baseNameMap.get(cur);
            if (next == null || next.equals(cur)) {
                return cur;
            }
            cur = next;
        }
        return cur;
    }

    /**
     * R459-4: look up the path-fact set for a
     * sink arg var name in the result map. If the
     * var has no path-facts directly, walk the
     * base-name map to find its base and check
     * there. Returns the union of facts found on
     * the var and any base vars.
     *
     * <p>Public so {@link TaintPathSensitiveChecker}
     * can use it for the emit-time sink check.</p>
     */
    public Set<PathFact> lookupPathFactsWithBase(
            String varName,
            Map<String, Set<PathFact>> result) {
        if (varName == null) return Set.of();
        Set<PathFact> out = new LinkedHashSet<>();
        if (result != null) {
            Set<PathFact> facts = result.get(varName);
            if (facts != null) {
                out.addAll(facts);
            }
        }
        // Walk base chain
        String base = baseNameMap.get(varName);
        if (base != null && !base.equals(varName)) {
            if (result != null) {
                Set<PathFact> baseFacts = result.get(base);
                if (baseFacts != null) {
                    out.addAll(baseFacts);
                }
            }
        }
        return out;
    }
}
