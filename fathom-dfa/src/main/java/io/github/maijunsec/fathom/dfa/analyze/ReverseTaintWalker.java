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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.solver.CheckResult;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacCfg;
import io.github.maijunsec.fathom.tac.ir.TacCfgBuilder;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R90-1: Z3-based reverse taint walker (intra-procedural).
 *
 * <p>Walks backward from a sink call through a function's CFG, locates
 * every taint source call reachable from the same entry, and for each
 * (source, sink) pair builds a {@link ReversePath} annotated with
 * the path conditions collected along the way. The symbolic
 * interpreter ({@link SymbolicInterpreter}) then asks Z3 whether the
 * path is feasible &mdash; only SAT paths are returned.</p>
 *
 * <h2>Scope (R90-1, intra-procedural)</h2>
 * <ul>
 *   <li>Single function only. Cross-procedural handling is R90-2.</li>
 *   <li>Source identification: callee name matches a prefix in
 *       {@code sourcePatterns}. A source call is reported for every
 *       reachable pair (no def-use tracking yet).</li>
 *   <li>Path conditions: collected from EQ / NEQ / LT / LE / GT / GE
 *       {@link TacInstruction.Branch} terminators encountered on the
 *       reverse path. Complex conditions (no constant RHS, or
 *       non-constant operands on both sides) are skipped &mdash; the
 *       Z3 solver will see the path as unconstrained and may report
 *       SAT conservatively.</li>
 *   <li>Def-use tracking: not yet implemented. R90-1 reports every
 *       source call that the function entry can reach, regardless of
 *       which source call actually produces the value dereferenced at
 *       the sink. R90-2 will add the def-use chain.</li>
 * </ul>
 *
 * <h2>Design rationale</h2>
 * <p>The forward taint in {@link TaintChecker} marks every function
 * parameter as auto-tainted, which produces corpus-specific FP (the
 * 65-family Juliet pattern: helpers that take a single
 * {@code char * data} and forward it to a sink). A Z3-verified
 * reverse walk provides a corpus-independent way to confirm a taint
 * finding: a path is genuine only if a taint source actually reaches
 * the sink through a Z3-feasible path. Cross-procedural handling
 * (R90-2) will replace the heuristic
 * {@code TaintChecker.isTunnelHelper} with this general mechanism.</p>
 *
 * <h2>Output type</h2>
 * <p>The walker returns {@link ReversePath} &mdash; a checker-agnostic
 * intermediate result &mdash; rather than {@link SuspiciousPath}
 * (which requires a non-null {@code checker} / {@code sinkKind} /
 * {@code sourceKind}). The caller wraps {@code ReversePath} into a
 * fully-formed {@code SuspiciousPath} when it knows which checker
 * is asking and which fact kinds to record.</p>
 *
 * <h2>R90-2: cross-procedural handling</h2>
 *
 * <p>{@link #walk} answers the intra-procedural question "is there
 * a reachable taint source inside the same function that contains
 * the sink?" R90-2 adds {@link #walkAtCallSite}, which answers the
 * cross-procedural question: "is the argument of this call site
 * tainted by a source in the caller?" The two share the same
 * path-condition collection and Z3-verdict policy.</p>
 */
public final class ReverseTaintWalker {

    private ReverseTaintWalker() {}

    // R193: shared SymbolicInterpreter across all walk() / walkAtCallSite()
    // invocations. The interpreter holds a (potentially) expensive
    // Z3 Context pool; allocating a fresh interpreter per call
    // pays the Z3 init cost on every reverse-walk invocation. The
    // interpreter is thread-safe (the Z3 context is wrapped in a
    // ThreadLocal inside Z3Solver), so a single static instance
    // is safe to share across bbPool / solverPool workers.
    private static final SymbolicInterpreter SHARED_INTERPRETER =
            new SymbolicInterpreter();

    /**
     * One feasible reverse path: a source call name, the SSA var at
     * the sink's data argument, and the path conditions that must
     * hold for execution to flow from the source to the sink.
     */
    public record ReversePath(
            String sourceName,
            TacOperand.TacVar sinkVar,
            List<SuspiciousPath.PathCondition> pathConditions) {

        public ReversePath {
            sourceName = (sourceName == null) ? "" : sourceName;
            pathConditions = (pathConditions == null)
                    ? List.of() : List.copyOf(pathConditions);
        }
    }

    /**
     * Find every feasible taint path ending at {@code sinkCall} inside
     * {@code fn}. Returns one {@link ReversePath} per reachable
     * source call; paths the Z3 solver cannot confirm are dropped.
     *
     * @param fn              function containing the sink
     * @param sinkCall        the sink call instruction
     * @param sinkArgIdx      which argument carries the data of interest
     * @param sourcePatterns  callee-name prefixes that identify a taint source
     *                        (e.g. {@code Set.of("recv", "fgets", "getenv")})
     * @return                list of feasible ReversePath; empty if no
     *                        reachable source, the sink cannot be located,
     *                        or every candidate path is infeasible
     */
    public static List<ReversePath> walk(TacFunction fn,
                                         TacInstruction.Call sinkCall,
                                         int sinkArgIdx,
                                         Set<String> sourcePatterns) {
        if (fn == null || sinkCall == null) return List.of();
        TacOperand sinkArg = (sinkArgIdx >= 0 && sinkArgIdx < sinkCall.arguments().size())
                ? sinkCall.arguments().get(sinkArgIdx) : null;
        TacOperand.TacVar sinkVar = (sinkArg instanceof TacOperand.TacVar tv) ? tv : null;
        List<ReversePath> intra = collectReversePaths(fn, sinkCall, sinkVar, sourcePatterns);
        if (!intra.isEmpty()) return intra;
        // R208: same return-from-call expansion as walkAtCallSite
        // (intra-procedural sink can also flow from a Call result).
        if (sinkVar != null) {
            List<ReversePath> viaCallee = walkThroughCallResult(
                    fn, sinkVar, sourcePatterns);
            if (!viaCallee.isEmpty()) return viaCallee;
        }
        return intra;
    }

    /**
     * R90-2: walk back from a Call instruction in {@code fn}'s CFG to
     * find reachable taint sources. The "sink" in this view is the
     * call site itself &mdash; the actual sink lives in the callee.
     * This answers the cross-procedural question: "is the argument
     * of this call site tainted by a source in the caller?".
     *
     * <p>For 65-family Juliet patterns this is exactly the
     * information the forward taint's R5 in-pass needs: when the
     * caller is {@code goodG2B} (which passes a literal), the
     * walker reports zero reachable sources, so the callee's
     * intra-function emission is correctly suppressed; when the
     * caller is {@code bad} (which calls {@code recv} first), the
     * walker reports one reachable source, so the finding is kept.</p>
     *
     * <p>Def-use tracking is intentionally absent (same limitation
     * as {@link #walk}): the walker reports any reachable source,
     * not the specific source that produces the call argument. This
     * is conservative in the false-positive direction; a follow-up
     * R90 round will tighten it with a def-use chain.</p>
     *
     * @param fn              caller function containing the call site
     * @param callSite        the Call instruction being verified
     * @param argIdx          which argument to the call carries the
     *                        data of interest
     * @param sourcePatterns  callee-name prefixes that identify a
     *                        taint source
     * @return                list of feasible ReversePath; empty if
     *                        no reachable source, the call site can't
     *                        be located, or every candidate path is
     *                        infeasible
     */
    public static List<ReversePath> walkAtCallSite(TacFunction fn,
                                                   TacInstruction.Call callSite,
                                                   int argIdx,
                                                   Set<String> sourcePatterns) {
        if (fn == null || callSite == null) return List.of();
        TacOperand arg = (argIdx >= 0 && argIdx < callSite.arguments().size())
                ? callSite.arguments().get(argIdx) : null;
        TacOperand.TacVar sinkVar = (arg instanceof TacOperand.TacVar tv) ? tv : null;
        List<ReversePath> intra = collectReversePaths(fn, callSite, sinkVar, sourcePatterns);
        if (!intra.isEmpty()) return intra;
        // R208: caller has no reachable source for the arg, but the
        // arg might be the result of a Call to a callee that returns
        // tainted data. Recurse one level into the callee to check.
        if (sinkVar != null) {
            List<ReversePath> viaCallee = walkThroughCallResult(
                    fn, sinkVar, sourcePatterns);
            if (!viaCallee.isEmpty()) return viaCallee;
        }
        // R267: the argument may have been filled by a callee that
        // writes tainted data THROUGH it - the C++ reference-parameter
        // pattern:
        //   void badSource(char * &data) {
        //       recv(sock, (char *)(data + len), ...);   // source
        //   }
        //   void bad() {
        //       char * data = buffer;
        //       badSource(data);          // the callee fills *data
        //       vfprintf(stdout, data, args);   // sink
        //   }
        // The caller's forward taint already knows `data` is tainted
        // after `badSource` returns (the R395b reference propagation),
        // but the reverse walk had no way to see it: the value is not
        // a call result, and the source lives in another function. The
        // walker therefore reported "no reachable source" and the
        // deferred candidate was dropped - a false negative on every
        // Juliet "62" flow variant (data flows through a C++
        // reference from one function to another, in a different
        // source file).
        if (sinkVar != null) {
            List<ReversePath> viaWriteThrough = walkThroughWriteThrough(
                    fn, callSite, sinkVar, sourcePatterns);
            if (!viaWriteThrough.isEmpty()) return viaWriteThrough;
        }
        return intra;
    }

    /**
     * R267: the argument of {@code callSite} was filled with tainted
     * data by an earlier call in the same function whose callee writes
     * through the parameter it was passed.
     *
     * <p>The write-through call has to come <em>before</em> the call
     * site being checked: only then does the value at the argument
     * carry the taint. The comparison is by position in the
     * function's block list, which is the order the engine walks the
     * instructions in.</p>
     */
    private static List<ReversePath> walkThroughWriteThrough(TacFunction fn,
                                                              TacInstruction.Call callSite,
                                                              TacOperand.TacVar sinkVar,
                                                              Set<String> sourcePatterns) {
        if (fn == null || callSite == null || sinkVar == null) return List.of();
        if (sourcePatterns == null || sourcePatterns.isEmpty()) return List.of();
        // Position of the call site in the function's instruction
        // order. The walk below counts positions as it goes, so the
        // comparison is O(1) per instruction instead of a second
        // scan of the function per candidate.
        int sitePos = -1;
        int pos = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == callSite) { sitePos = pos; }
                pos++;
            }
        }
        pos = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                int here = pos++;
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (c == callSite) continue;
                if (sitePos >= 0 && here >= sitePos) continue;
                // Cheap pre-filter: the call has to pass the very
                // variable the question is about. Without it every
                // call in the function would cost a callee lookup,
                // and the callee lookup is the expensive part.
                boolean passes = false;
                for (TacOperand arg : c.arguments()) {
                    if (arg instanceof TacOperand.TacVar av
                            && av.name().equals(sinkVar.name())) {
                        passes = true;
                        break;
                    }
                }
                if (!passes) continue;
                String nm = calleeName(fn, c);
                if (nm == null) continue;
                TacFunction calleeFn = resolveCallee(nm);
                if (calleeFn == null) continue;
                for (int i = 0; i < c.arguments().size(); i++) {
                    TacOperand arg = c.arguments().get(i);
                    if (!(arg instanceof TacOperand.TacVar av)) continue;
                    if (!av.name().equals(sinkVar.name())) continue;
                    if (!calleeWritesTaintedThrough(calleeFn, i, sourcePatterns)) {
                        continue;
                    }
                    return List.of(new ReversePath(
                            "write-through-" + nm, sinkVar, List.of()));
                }
            }
        }
        return List.of();
    }

    /**
     * R267: does {@code calleeFn} write tainted data through its
     * parameter at {@code paramIdx}?
     *
     * <p>The callee counts as writing tainted data through the
     * parameter when it calls a taint source whose buffer argument
     * derives from that parameter - the Juliet shape is
     * {@code recv(sock, (char *)(data + len), ...)} with {@code data}
     * the reference parameter. The buffer argument is followed
     * through the pointer arithmetic the TAC lowering produces
     * ({@code cast_N} over {@code binop_N}) down to the variable it
     * names.</p>
     */
    public static boolean calleeWritesTaintedThrough(TacFunction calleeFn,
                                              int paramIdx,
                                              Set<String> sourcePatterns) {
        if (calleeFn == null || paramIdx < 0) return false;
        java.util.List<TacOperand.TacVar> params = calleeFn.parameters();
        if (paramIdx >= params.size()) return false;
        String paramName = params.get(paramIdx).name();
        // Collect the source calls once; the pointer-arithmetic walk
        // below is the expensive part, so it only runs for the
        // arguments of a call that is a taint source.
        java.util.List<TacInstruction.Call> sourceCalls = new java.util.ArrayList<>();
        for (TacBasicBlock block : calleeFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String nm = calleeName(calleeFn, c);
                if (nm == null || !matchesAnyPrefix(nm, sourcePatterns)) continue;
                sourceCalls.add(c);
            }
        }
        for (TacInstruction.Call c : sourceCalls) {
            for (TacOperand arg : c.arguments()) {
                for (String root : rootVarsOf(arg, calleeFn, 0)) {
                    if (root.equals(paramName)
                            || root.startsWith(paramName + "_")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * R267: the variable names an operand ultimately refers to,
     * following the TAC lowering's pointer arithmetic
     * ({@code cast_N} / {@code binop_N} / {@code gep_N}) back to the
     * variables it is built from.
     */
    private static java.util.Set<String> rootVarsOf(TacOperand op,
                                                    TacFunction fn,
                                                    int depth) {
        final int MAX_DEPTH = 6;
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (op == null || fn == null || depth > MAX_DEPTH) return out;
        if (!(op instanceof TacOperand.TacVar tv)) return out;
        out.add(tv.name());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // The pattern variables are named apart on purpose: a
                // pattern variable of an `if` condition is in scope
                // in the else branch, so reusing one name across the
                // branches of the chain only compiles on Java 21 and
                // later.
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar t1
                        && t1.name().equals(tv.name())) {
                    out.addAll(rootVarsOf(a.source(), fn, depth + 1));
                } else if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar t2
                        && t2.name().equals(tv.name())) {
                    out.addAll(rootVarsOf(ca.source(), fn, depth + 1));
                } else if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar t3
                        && t3.name().equals(tv.name())) {
                    out.addAll(rootVarsOf(bo.left(), fn, depth + 1));
                    out.addAll(rootVarsOf(bo.right(), fn, depth + 1));
                } else if (ins instanceof TacInstruction.GetElementPtr gep
                        && gep.target().name().equals(tv.name())) {
                    // GetElementPtr.target() is already a TacVar, so
                    // an instanceof on it would be an unconditional
                    // pattern - a Java 21 form the module does not
                    // compile with.
                    out.addAll(rootVarsOf(gep.base(), fn, depth + 1));
                }
            }
        }
        return out;
    }

    /**
     * R267: the position of an instruction in the function's block
     * list, used to tell "the write happened before the call site"
     * from "the write happens later". Returns -1 when the
     * instruction is not found.
     */
    private static int instructionPosition(TacFunction fn,
                                           TacInstruction target) {
        if (fn == null || target == null) return -1;
        int pos = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == target) return pos;
                pos++;
            }
        }
        return -1;
    }

    /**
     * R208: cross-procedural return-from-call walker. If the sink
     * argument in the caller is the result of a Call to another
     * function, the callee may itself return a tainted value &mdash;
     * the caller's reverse walk would otherwise miss this and R188a
     * would drop a true-positive finding.
     *
     * <p>Entry point used by both {@link #walk} and
     * {@link #walkAtCallSite} after their intra-procedural search
     * reports zero reachable sources. Resolves the defining Call of
     * {@code sinkVar} in {@code fn}, then recursively asks
     * {@link #calleeReturnsTaintedData} whether the callee returns
     * data traceable to a source.</p>
     *
     * <p>Cycle-safe: passes a per-call {@code visited} set keyed by
     * function name; recursion is bounded by
     * {@link #MAX_RETURN_RECURSION}. Non-resolvable callees (no
     * function body, or non-TacVar callee like an indirect function
     * pointer) return an empty list &mdash; the conservative caller
     * keeps the finding.</p>
     */
    private static List<ReversePath> walkThroughCallResult(TacFunction fn,
                                                            TacOperand.TacVar sinkVar,
                                                            Set<String> sourcePatterns) {
        if (fn == null || sinkVar == null) return List.of();
        TacInstruction.Call definingCall = findDefiningCall(fn, sinkVar);
        if (definingCall == null) return List.of();
        String calleeName = calleeName(fn, definingCall);
        if (calleeName == null) return List.of();
        // Don't recurse into the sink function itself (would loop
        // forever on patterns where the sink is reached from the
        // same function via a Call).
        if (calleeName.equals(fn.name())) return List.of();
        TacFunction calleeFn = resolveCallee(calleeName);
        if (calleeFn == null) return List.of();
        Set<String> visited = new HashSet<>();
        visited.add(fn.name());
        if (calleeReturnsTaintedData(calleeFn, sourcePatterns, visited, 0)) {
            // Synthesize a reverse path: the source is reached
            // through the callee. sourceName uses the callee name
            // (the most concrete site the caller can name) and the
            // path conditions are empty (the walk-through-call
            // expansion is Z3-untouched at this granularity).
            return List.of(new ReversePath(
                    "return-from-" + calleeName, sinkVar, List.of()));
        }
        return List.of();
    }

    /**
     * R208: find the Call instruction in {@code fn} whose result
     * (transitively) defines {@code sinkVar}. The TAC lowering
     * turns {@code x = f()} into a {@code Call t = f()} followed
     * by an {@code Assign x = t} (or sometimes a chain of
     * Assigns). The walker must therefore follow the
     * assign-chain from {@code sinkVar} back to the Call that
     * produced it. Returns {@code null} when {@code sinkVar} is
     * not the result of any Call in {@code fn} (e.g. an Alloca
     * or Load).
     */
    private static TacInstruction.Call findDefiningCall(TacFunction fn,
                                                         TacOperand.TacVar sinkVar) {
        if (fn == null || sinkVar == null) return null;
        Set<String> seen = new HashSet<>();
        TacOperand.TacVar cur = sinkVar;
        // Bounded follow: at most 16 Assign hops to avoid
        // pathological cycles (assign-chain can in theory loop,
        // though TAC builder never produces that).
        for (int hop = 0; hop < 16; hop++) {
            String key = cur.name() + "#" + cur.version();
            if (!seen.add(key)) return null;
            TacInstruction.Call found = findDefiningCallOneHop(fn, cur);
            if (found != null) return found;
            // Advance: find the Assign that defines cur.
            TacOperand.TacVar next = findAssignSource(fn, cur);
            if (next == null) return null;
            cur = next;
        }
        return null;
    }

    /** One-hop helper: scan {@code fn} for a Call (or Invoke)
     * whose target matches {@code tv}. */
    private static TacInstruction.Call findDefiningCallOneHop(TacFunction fn,
                                                              TacOperand.TacVar tv) {
        for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(tv.name())
                        && ct.version() == tv.version()) {
                    return c;
                }
                if (ins instanceof TacInstruction.Invoke iv
                        && iv.target() instanceof TacOperand.TacVar it
                        && it.name().equals(tv.name())
                        && it.version() == tv.version()) {
                    return new TacInstruction.Call(
                            iv.target(), iv.function(), iv.arguments());
                }
            }
        }
        return null;
    }

    /** Find the source of an {@code Assign x = y} in {@code fn}
     * where {@code y} is the only operand and the target is
     * {@code tv}. Returns null if no such Assign exists. */
    public static TacOperand.TacVar findAssignSource(TacFunction fn,
                                                      TacOperand.TacVar tv) {
        for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar at
                        && at.name().equals(tv.name())
                        && at.version() == tv.version()
                        && a.source() instanceof TacOperand.TacVar src) {
                    return src;
                }
            }
        }
        return null;
    }

    /**
     * <b>R359:</b> the aggregate a MEMBER READ read from.
     *
     * <p>{@code field_0 = extractvalue box_1, 0} reads a member out of
     * an aggregate, so the value of the member is a value OF that
     * aggregate: a chain that walks the taint backwards continues at
     * the aggregate.  This is a shape of its own - the Assign reader
     * answers "who assigned this variable", this one answers "which
     * aggregate was this member read from" - and the two live next to
     * each other.</p>
     *
     * @param fn the function
     * @param tv the variable the member read produced
     * @return the aggregate, or {@code null} when the variable did not
     *         come from a member read
     */
    public static TacOperand.TacVar findMemberReadAggregate(
            TacFunction fn, TacOperand.TacVar tv) {
        if (fn == null || tv == null) return null;
        for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.ExtractValue ev
                        && ev.target().name().equals(tv.name())
                        && ev.target().version() == tv.version()
                        && ev.aggregate() instanceof TacOperand.TacVar agg) {
                    return agg;
                }
            }
        }
        return null;
    }

    /**
     * R208: resolve a callee by name through the analysis store.
     * Returns {@code null} when the callee is not in the store
     * (e.g. a library function). The lookup is intentionally a
     * best-effort symbol search via the active call graph: a
     * {@code null} return is treated as "not analysable" and the
     * caller falls back to its conservative no-op.
     *
     * <p>The store is reachable from a thread-local set in
     * {@link AnalysisEngine}; when this walker runs inside the
     * engine the active store is automatically populated. For
     * standalone unit tests, the resolver is wired through a
     * test-only setStoreForTest hook.</p>
     */
    public static TacFunction resolveCallee(String calleeName) {
        if (calleeName == null) return null;
        if (RESOLVER != null) {
            return RESOLVER.apply(calleeName);
        }
        return null;
    }

    /**
     * R208: function-interface hook for the test harness. The
     * production code path goes through
     * {@link AnalysisEngine#installCalleeResolver}, which installs
     * a resolver that consults the active {@code GlobalTACStore}.
     * Tests use the same hook to inject a static program.
     */
    @FunctionalInterface
    public interface CalleeResolver {
        TacFunction apply(String name);
    }

    private static volatile CalleeResolver RESOLVER;

    /**
     * R208: install a thread-safe callee resolver. The resolver is
     * invoked from {@link #resolveCallee} and may return {@code
     * null} for non-resolvable names. The same resolver is shared
     * across all walker invocations in the JVM.
     */
    public static void setCalleeResolver(CalleeResolver r) { RESOLVER = r; }

    /**
     * R208: maximum recursion depth for {@link
     * #calleeReturnsTaintedData}. Beyond this depth the walker
     * returns false (not tainted) to keep the cost bounded &mdash;
     * deep chains are unlikely to be the source of a meaningful FP
     * and the conservative caller keeps the finding.
     */
    private static final int MAX_RETURN_RECURSION = 4;

    /**
     * R208: does the callee return data traceable to a source
     * call? Checks two patterns:
     *
     * <ol>
     *   <li><b>Direct return-of-source</b>: any {@code return c(...)}
     *       where {@code c} matches {@code sourcePatterns}. Catches
     *       the most common FP pattern (helper that just forwards
     *       the source to the caller).</li>
     *   <li><b>Return-of-local-tainted-variable</b>: any
     *       {@code return x} where {@code x} is defined (within the
     *       callee) by a Call matching {@code sourcePatterns} or by
     *       a Call that itself returns tainted data (one-level
     *       recursion, bounded by {@link #MAX_RETURN_RECURSION}).</li>
     * </ol>
     *
     * <p>If a callee returns a value through multiple return
     * statements, only one needs to be tainted for this to return
     * true. The {@code visited} set is used to prevent cycles;
     * recursion stops at {@link #MAX_RETURN_RECURSION}.</p>
     */
    private static boolean calleeReturnsTaintedData(TacFunction fn,
                                                    Set<String> sourcePatterns,
                                                    Set<String> visited,
                                                    int depth) {
        if (fn == null) return false;
        if (depth > MAX_RETURN_RECURSION) return false;
        String key = fn.name();
        if (key == null) return false;
        if (!visited.add(key)) return false;   // cycle

        for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (!(ins instanceof TacInstruction.Return ret)) continue;
                TacOperand val = ret.value();
                if (val == null) continue;   // void return

                // Pattern 1: direct return of source call.
                if (val instanceof TacOperand.TacConst tc
                        && tc.value() instanceof String s
                        && matchesAnyPrefix(s, sourcePatterns)) {
                    return true;
                }
                // The Call constant shape: "recv" const + args.
                // For return values, the most common shape is
                // a TacVar (the SSA result of a Call) or a
                // direct Call as the return value.
                if (isCallResultMatchingSource(fn, val, sourcePatterns)) {
                    return true;
                }

                // Pattern 2: return of a variable defined from a
                // source in the same function (one-level walk).
                if (val instanceof TacOperand.TacVar tv) {
                    if (localVarHasSourceDef(fn, tv, sourcePatterns, visited, depth)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * R208: is {@code val} the direct result of a Call in {@code
     * fn} whose callee matches {@code sourcePatterns}? Walks
     * through any Assign chain (TAC lowers {@code x = f()} as
     * {@code t = f(); x = t}). Conservative on miss: returns
     * false.
     */
    private static boolean isCallResultMatchingSource(TacFunction fn,
                                                     TacOperand val,
                                                     Set<String> sourcePatterns) {
        if (val == null) return false;
        if (!(val instanceof TacOperand.TacVar tv)) return false;
        // Walk the Assign chain.
        Set<String> seen = new HashSet<>();
        TacOperand.TacVar cur = tv;
        for (int hop = 0; hop < 16; hop++) {
            String key = cur.name() + "#" + cur.version();
            if (!seen.add(key)) return false;
            TacInstruction.Call def = findDefiningCallOneHop(fn, cur);
            if (def != null) {
                String nm = calleeName(fn, def);
                if (nm != null && matchesAnyPrefix(nm, sourcePatterns)) {
                    return true;
                }
                return false;   // the chain ended at a Call, but not a source
            }
            TacOperand.TacVar next = findAssignSource(fn, cur);
            if (next == null) return false;
            cur = next;
        }
        return false;
    }

    private static boolean localVarHasSourceDef(TacFunction fn,
                                                TacOperand.TacVar tv,
                                                Set<String> sourcePatterns,
                                                Set<String> visited,
                                                int depth) {
        // Walk the Assign chain looking for a Call that produces
        // {@code tv} (directly or transitively via {@code x = y}).
        Set<String> seen = new HashSet<>();
        TacOperand.TacVar cur = tv;
        for (int hop = 0; hop < 16; hop++) {
            String key = cur.name() + "#" + cur.version();
            if (!seen.add(key)) return false;
            boolean found = false;
            for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Call c
                            && c.target() instanceof TacOperand.TacVar ct
                            && ct.name().equals(cur.name())
                            && ct.version() == cur.version()) {
                        String nm = calleeName(fn, c);
                        if (nm != null && matchesAnyPrefix(nm, sourcePatterns)) {
                            return true;
                        }
                        // The defining Call is to a non-source;
                        // recurse: does the callee return tainted?
                        TacFunction callee = resolveCallee(nm);
                        if (callee != null && !nm.equals(fn.name())
                                && calleeReturnsTaintedData(
                                        callee, sourcePatterns, visited, depth + 1)) {
                            return true;
                        }
                        found = true;
                        break;
                    }
                }
                if (found) break;
            }
            if (found) return false;
            // Advance: follow the Assign chain.
            TacOperand.TacVar next = findAssignSource(fn, cur);
            if (next == null) return false;
            cur = next;
        }
        return false;
    }

    /**
     * Shared core for {@link #walk} and {@link #walkAtCallSite}:
     * locate the block that contains the target instruction
     * (a sink call or a call site), then for every reachable
     * source call in the function, build a {@link ReversePath}
     * and Z3-verify its path conditions.
     */
    private static List<ReversePath> collectReversePaths(TacFunction fn,
                                                         TacInstruction.Call target,
                                                         TacOperand.TacVar sinkVar,
                                                         Set<String> sourcePatterns) {
        if (fn == null || target == null) return List.of();
        Set<String> sources = (sourcePatterns == null) ? Set.of() : sourcePatterns;
        if (sources.isEmpty()) return List.of();

        TacCfg cfg = TacCfgBuilder.build(fn);
        String targetLabel = findBlockOf(cfg, target);
        if (targetLabel == null) return List.of();

        // Collect (source, path-conditions) pairs.
        List<ReversePath> candidates = new ArrayList<>();
        for (TacCfg.CfgBlock block : cfg.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String callee = calleeName(fn, c);
                if (callee == null) continue;
                if (!matchesAnyPrefix(callee, sources)) continue;
                if (!canReach(cfg, block.label(), targetLabel)) continue;
                List<SuspiciousPath.PathCondition> path =
                        collectPathConditions(cfg, block.label(), targetLabel);
                if (path == null) continue;
                candidates.add(new ReversePath(callee, sinkVar, path));
            }
        }
        if (candidates.isEmpty()) return List.of();

        // Z3-verify each candidate. UNSAT discards; UNKNOWN is
        // treated as SAT (conservative direction &mdash; the symbolic
        // interpreter's Z3 path currently returns UNKNOWN on
        // multi-variable feasibility queries, and a tighter Z3 path
        // is a follow-up round). The literal-literal fold inside
        // collectPathConditions already drops the only case we
        // can be sure of (e.g. {@code if (1 == 0) sink(buf)}).
        // R193: use the shared static SymbolicInterpreter instead
        // of allocating a fresh one per walk() call. The fresh
        // allocation paid the Z3 init cost on every call; the
        // shared instance reuses the underlying Z3 Context pool.
        SymbolicInterpreter si = SHARED_INTERPRETER;
        List<ReversePath> out = new ArrayList<>();
        for (ReversePath cand : candidates) {
            SuspiciousPath probe = new SuspiciousPath(
                    NoopChecker.INSTANCE,
                    NoopChecker.NOOP_KIND,
                    NoopChecker.NOOP_KIND,
                    cand.sourceName,
                    cand.sinkVar,
                    cand.pathConditions,
                    null,
                    null);
            CheckResult r;
            try {
                r = si.checkPath(probe, null);
            } catch (Throwable t) {
                // Defensive: a malformed Z3 query should not crash
                // the caller. Fall through to the UNKNOWN-as-feasible
                // policy below.
                r = CheckResult.unknown();
            }
            // R90-1 verdict policy: SAT and UNKNOWN both keep the
            // path. UNSAT is the only verdict that drops it.
            if (r == null || r.isSat() || r.isUnknown()) {
                out.add(cand);
            }
        }
        return out;
    }

    /**
     * Forward reachability: can execution reach {@code target} starting
     * from {@code start}? Skips {@code exitLabel} and avoids infinite
     * loops on cyclic CFGs via a visited set.
     */
    private static boolean canReach(TacCfg cfg, String start, String target) {
        if (start == null || target == null) return false;
        if (start.equals(target)) return true;
        Set<String> visited = new HashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(start);
        visited.add(start);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            for (TacCfg.CfgEdge e : cfg.successors(cur)) {
                if (e.to().equals(cfg.exitLabel())) continue;
                if (e.to().equals(target)) return true;
                if (visited.add(e.to())) queue.add(e.to());
            }
        }
        return false;
    }

    /**
     * Reverse walk from {@code sinkLabel} to {@code sourceLabel},
     * collecting branch conditions along the way. Returns null if no
     * reverse path exists.
     *
     * <p>An edge whose branch condition is provably false in the
     * direction that leads to the sink is dead: control flow cannot
     * take it. Such an edge is skipped, not fatal &mdash; a merge
     * block has several predecessors and only one of them may be
     * dead. When the dead edge is the only way into the sink (e.g.
     * {@code if (1 == 0) sink(buf)} on the true side) the walk runs
     * out of edges and reports no path, which is the same verdict the
     * old "abort on the first dead edge" behaviour produced &mdash;
     * but for the right reason, and without discarding the live
     * routes behind a merge.</p>
     */
    private static List<SuspiciousPath.PathCondition> collectPathConditions(
            TacCfg cfg, String sourceLabel, String sinkLabel) {
        if (sourceLabel.equals(sinkLabel)) return List.of();
        List<SuspiciousPath.PathCondition> path = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        Deque<String> stack = new ArrayDeque<>();
        stack.push(sinkLabel);
        visited.add(sinkLabel);
        while (!stack.isEmpty()) {
            String cur = stack.pop();
            if (cur.equals(sourceLabel)) return path;
            for (TacCfg.CfgEdge e : cfg.predecessors(cur)) {
                if (visited.contains(e.from())) continue;
                Boolean feasible = addBranchCondition(cfg, e.from(), cur, path);
                if (Boolean.FALSE.equals(feasible)) {
                    // R269: this edge is dead - the branch condition
                    // decides that control flow cannot take it. It is
                    // only ONE of the ways into `cur`: a merge block
                    // has several predecessors, and the live ones can
                    // still lead to the source. Aborting the whole
                    // search here dropped every real path behind the
                    // merge (the Juliet CWE-134 / CWE-78 `if (1) {…}`
                    // flow variants lost 180 / 300 true positives that
                    // way). Skip the dead edge and keep searching; if
                    // no other route reaches the source the stack
                    // empties and the walk reports no path - the same
                    // verdict the abort produced, for the right
                    // reason.
                    continue;
                }
                visited.add(e.from());
                stack.push(e.from());
            }
        }
        return null;
    }

    /**
     * If the last instruction of {@code predLabel}'s block is a
     * {@link TacInstruction.Branch} whose true or false target is
     * {@code succLabel}, extract the branch condition and append to
     * {@code path}.
     *
     * <p>Only simple literal-RHS conditions are extracted
     * (EQ/NEQ/LT/LE/GT/GE with a constant on one side). More
     * complex conditions are silently skipped &mdash; the symbolic
     * interpreter will treat the path as unconstrained, which is
     * the conservative direction.</p>
     *
     * <p>For fully literal conditions (e.g. {@code 1 == 0}), the
     * constant is folded directly: if the result conflicts with
     * the branch direction (e.g. the condition is false and the
     * sink is on the true side), the method returns
     * {@code Boolean.FALSE} so the caller can drop the path. This
     * is what makes the {@code if (1 == 0) sink(buf)} pattern
     * correctly report zero feasible paths.</p>
     *
     * @return {@code Boolean.TRUE} if the branch is consistent
     *         (continue walking), {@code Boolean.FALSE} if the
     *         branch is provably infeasible, {@code null} if the
     *         branch is not analysable (treated as feasible)
     */
    private static Boolean addBranchCondition(TacCfg cfg, String predLabel,
                                              String succLabel,
                                              List<SuspiciousPath.PathCondition> path) {
        TacCfg.CfgBlock predBlock = blockOf(cfg, predLabel);
        if (predBlock == null || predBlock.instructions().isEmpty()) return null;
        TacInstruction last = predBlock.instructions()
                .get(predBlock.instructions().size() - 1);
        if (!(last instanceof TacInstruction.Branch br)) return null;
        boolean onTrue = br.trueLabel().equals(succLabel);

        // R269: the TAC folds a constant comparison (`1 == 0`) into a
        // literal condition. A literal condition decides the branch -
        // the arm that does not match it never runs - so the path
        // through the other arm is infeasible. Before the fold this
        // case was reached through the BinaryOp below; with the fold
        // there is no BinaryOp left to look at, and the path would
        // have been reported as feasible.
        if (br.condition() instanceof TacOperand.TacConst lit) {
            Boolean truth = literalTruth(lit);
            if (truth == null) return null;
            return truth == onTrue ? Boolean.TRUE : Boolean.FALSE;
        }

        if (!(br.condition() instanceof TacOperand.TacVar condVar)) return null;
        TacInstruction.BinaryOp bo = resolveBinaryOp(cfg, condVar);
        if (bo == null) return null;

        Long lhsConst = literalInt(bo.left());
        Long rhsConst = literalInt(bo.right());
        TacOperand.TacVar lhsVar = (bo.left() instanceof TacOperand.TacVar lv) ? lv : null;
        TacOperand.TacVar rhsVar = (bo.right() instanceof TacOperand.TacVar rv) ? rv : null;

        // Fully literal: fold directly. No PathCondition needed.
        if (lhsConst != null && rhsConst != null) {
            boolean cond = foldLiteral(bo.op(), lhsConst, rhsConst);
            // The path takes the branch only if `cond == onTrue`.
            if (cond != onTrue) return Boolean.FALSE;
            return Boolean.TRUE;
        }

        Condition.Operation direct = encodeOp(bo.op(), onTrue);
        if (direct == null) return null;
        if (lhsVar != null && rhsConst != null) {
            path.add(new SuspiciousPath.PathCondition(lhsVar, direct, rhsConst));
        } else if (rhsVar != null && lhsConst != null) {
            Condition.Operation flipped = flipSide(direct);
            if (flipped != null) {
                path.add(new SuspiciousPath.PathCondition(rhsVar, flipped, lhsConst));
            }
        }
        return Boolean.TRUE;
    }

    /**
     * Constant-fold a binary comparison between two integer literals.
     * Returns the boolean value the comparison would produce at
     * runtime; if the comparison is not one of the ordering /
     * equality operators, returns {@code false} (which means
     * "infeasible" when the sink is on the true side, "feasible"
     * when on the false side &mdash; the caller's
     * {@code onTrue != cond} check handles both directions).
     */
    private static boolean foldLiteral(BinaryOperator op, long lhs, long rhs) {
        return switch (op) {
            case EQ -> lhs == rhs;
            case NE -> lhs != rhs;
            case LT -> lhs <  rhs;
            case LE -> lhs <= rhs;
            case GT -> lhs >  rhs;
            case GE -> lhs >= rhs;
            default -> false;
        };
    }

    /**
     * Encode the binary operator plus branch direction into a
     * {@link Condition.Operation} that says "what must be true on
     * this path for the branch to flow from the predecessor to the
     * successor".
     */
    private static Condition.Operation encodeOp(BinaryOperator op, boolean onTrue) {
        Condition.Operation direct;
        switch (op) {
            case EQ  -> direct = Condition.Operation.EQ;
            case NE  -> direct = Condition.Operation.NEQ;
            case LT  -> direct = Condition.Operation.LT;
            case LE  -> direct = Condition.Operation.LE;
            case GT  -> direct = Condition.Operation.GT;
            case GE  -> direct = Condition.Operation.GE;
            default  -> { return null; }
        }
        if (!onTrue) direct = negate(direct);
        return direct;
    }

    private static Condition.Operation negate(Condition.Operation op) {
        return switch (op) {
            case EQ  -> Condition.Operation.NEQ;
            case NEQ -> Condition.Operation.EQ;
            case LT  -> Condition.Operation.GE;
            case LE  -> Condition.Operation.GT;
            case GT  -> Condition.Operation.LE;
            case GE  -> Condition.Operation.LT;
            case ANY -> Condition.Operation.ANY;
        };
    }

    /**
     * When the comparison is on the swapped side (rhs is the variable
     * and lhs is the constant), the sense of the inequality flips.
     * E.g. {@code 5 < x} (LT with literal LHS, var RHS) is the same
     * as {@code x > 5} (GT with var LHS, literal RHS).
     */
    private static Condition.Operation flipSide(Condition.Operation op) {
        return switch (op) {
            case LT -> Condition.Operation.GT;
            case LE -> Condition.Operation.GE;
            case GT -> Condition.Operation.LT;
            case GE -> Condition.Operation.LE;
            default -> op;  // EQ / NEQ are symmetric
        };
    }

    private static TacCfg.CfgBlock blockOf(TacCfg cfg, String label) {
        int idx = cfg.indexOf(label);
        return idx < 0 ? null : cfg.blocks().get(idx);
    }

    private static String findBlockOf(TacCfg cfg, TacInstruction ins) {
        for (TacCfg.CfgBlock b : cfg.blocks()) {
            for (TacInstruction i : b.instructions()) {
                if (i == ins) return b.label();
            }
        }
        return null;
    }

    private static TacInstruction.BinaryOp resolveBinaryOp(TacCfg cfg, TacOperand.TacVar tv) {
        for (TacCfg.CfgBlock b : cfg.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar bt
                        && bt.name().equals(tv.name())
                        && bt.version() == tv.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    private static Long literalInt(TacOperand op) {
        if (op instanceof TacOperand.TacConst tc) {
            Object v = tc.value();
            if (v instanceof Long l) return l;
            if (v instanceof Integer i) return (long) i;
        }
        return null;
    }

    /**
     * R269: the truth value of a literal branch condition.
     *
     * <p>A number is true when it is not zero, a boolean by its own
     * value. Anything else (a name, a string) has no truth value the
     * analysis can see, which is reported as "not analysable" so the
     * path stays feasible.</p>
     */
    private static Boolean literalTruth(TacOperand.TacConst c) {
        Object v = c.value();
        if (v instanceof Boolean b) return b;
        if (v instanceof Number n) return n.longValue() != 0L;
        return null;
    }

    public static String calleeName(TacFunction fn, TacInstruction.Call c) {
        TacOperand calleeOp = c.function();
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            // Strip a single leading underscore so the
            // {@code #define _recv recv} IR form maps to {@code recv}
            // in the source set.
            return s.startsWith("_") ? s.substring(1) : s;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            // Strip the SSA version suffix (the part after the last
            // underscore, when it's all digits) so {@code recv_0}
            // resolves to {@code recv}.
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            if (idx > 0) {
                String tail = n.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    n = n.substring(0, idx);
                }
            }
            return n.startsWith("_") ? n.substring(1) : n;
        }
        return null;
    }

    /** Backward-compat overload when caller has no fn. */
    public static String calleeName(TacInstruction.Call c) {
        return calleeName(null, c);
    }

    private static boolean matchesAnyPrefix(String name, Set<String> patterns) {
        if (name == null || patterns == null) return false;
        for (String p : patterns) {
            if (p == null || p.isEmpty()) continue;
            if (name.equals(p) || name.startsWith(p)) return true;
        }
        return false;
    }
}
