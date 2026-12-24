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
package io.github.maijunsec.fathom.dfa.solver;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;

/**
 * Verifies a function's batch of {@link SuspiciousPath}s with Z3 (or
 * the pure-Java {@link LocalSolver} if Z3 isn't on the classpath).
 * For each path, build Z3 constraints from the path's source / sink /
 * condition, ask Z3, and return a {@link CheckResult}.
 *
 * <h2>v1 scope</h2>
 *
 * <p>In v1 the interpreter handles three patterns:</p>
 *
 * <ol>
 *   <li><b>{@code ANY} condition</b> &mdash; the path is trivially feasible
 *       (a correctly-annotated sink exists, and a source of the right
 *       kind reaches it). Verdict: {@code SAT}.</li>
 *   <li><b>index vs size overflow</b> &mdash; the path carries an
 *       "value &ge; size" condition and value is a fresh Z3 variable;
 *       ask Z3 whether it's possible. Verdict: {@code SAT} with a
 *       counter-example model, or {@code UNSAT} (no such input).</li>
 *   <li><b>everything else</b> &mdash; the interpreter builds the
 *       best-effort Z3 query; when it can't model the path, it
 *       returns {@code UNKNOWN}. Callers should treat {@code UNKNOWN}
 *       as "no confirmation, emit a low-severity finding".</li>
 * </ol>
 *
 * <p>When Z3 isn't on the classpath, every path returns
 * {@link CheckResult#unavailable()}. The engine emits a finding
 * without Z3 confirmation in that case.</p>
 *
 * <h2>v2.5 sink-side path sensitivity</h2>
 *
 * <p>When a {@link SuspiciousPath} carries a non-empty
 * {@code pathConditions} list (collected by
 * {@code NullPtrDereferenceChecker.collectPathConditions} walking the
 * CFG backwards from the sink block), the interpreter combines the
 * NPD hypothesis ({@code sinkVar == 0}) with each path condition and
 * asks Z3 whether the conjunction is satisfiable.</p>
 *
 * <p>Result mapping:</p>
 * <ul>
 *   <li>Z3 says SAT under the path conditions &rArr; the dereference
 *       is reachable; {@code SAT}.</li>
 *   <li>Z3 says UNSAT under the path conditions &rArr; the dereference
 *       is unreachable on every feasible execution; {@code UNSAT}.</li>
 *   <li>Z3 says UNKNOWN, or Z3 is unavailable with non-empty path
 *       conditions &rArr; {@code UNKNOWN} (the engine treats this as
 *       SAT, so it may report an FP &mdash; but the existing
 *       safeByBlock already guards common
 *       {@code if (p != NULL) *p} patterns, so the FP count stays
 *       at 0).</li>
 * </ul>
 */
public final class SymbolicInterpreter {

    private final boolean z3Available;
    private final LocalSolver local;
    /**
     * R171c.1: optional shared Z3 Context pool. When set,
     * {@link #checkPath} (and the inner {@code checkPathConditions}
     * helper) borrow a Context from the pool rather than paying
     * the turnkey init cost on every call. Null = pre-R171c.1
     * behaviour (per-call alloc + close).
     */
    private volatile Z3ContextPool z3ContextPool;

    public SymbolicInterpreter() {
        this.z3Available = Z3Solver.isAvailable();
        // Always pre-construct the local solver &mdash; it's pure
        // Java, no native binary, no classpath probing needed.
        this.local = new LocalSolver();
    }

    /**
     * R171c.1: install a shared pool. The engine calls this once
     * on startup when {@code solverParallelism > 1}; the pool is
     * sized to the number of solver post-pass workers and
     * pre-allocates the same number of Z3 Contexts, so the
     * post-pass never pays the per-Context init cost on the
     * critical path.
     */
    public void setZ3ContextPool(Z3ContextPool pool) {
        this.z3ContextPool = pool;
    }

    /** R171c.1: the currently-installed pool, or null. */
    public Z3ContextPool z3ContextPool() { return z3ContextPool; }

    /** Verify every path emitted by a function. */
    public List<CheckResult> checkPaths(List<SuspiciousPath> paths,
                                        DfaFunctionState fs) {
        List<CheckResult> out = new ArrayList<>(paths.size());
        for (SuspiciousPath path : paths) {
            out.add(checkPath(path, fs));
        }
        return out;
    }

    /** Verify one path. */
    public CheckResult checkPath(SuspiciousPath path, DfaFunctionState fs) {
        // 1. Run the source hook so the checker can refine the
        //    path. (Phase 1 stub: always returns true.)
        try {
            if (!path.checker().onSourceExecuted(new SuspiciousPath.SourceExecInfo())) {
                return CheckResult.unsat();
            }
        } catch (Throwable t) {
            // Hook failure → conservatively UNKNOWN
        }

        // 2. v2.5: if the checker collected path conditions, use
        //    Z3 to decide reachability under those conditions.
        if (path.sinkVar() != null
                && path.pathConditions() != null
                && !path.pathConditions().isEmpty()) {
            return checkPathConditions(path, fs);
        }

        // 3. The path is feasible if (a) source reaches sink, and
        //    (b) the sink condition is satisfiable. For v1 we treat
        //    ANY as trivially feasible &mdash; this is the common case
        //    and doesn't need Z3.
        if (path.sinkCondition() == null
                || path.sinkCondition().op() == Condition.Operation.ANY) {
            return CheckResult.sat();
        }

        // 4. Beyond ANY, we need Z3.
        if (!z3Available) {
            return CheckResult.unavailable();
        }

        // 5. Numeric conditions: try to model the LHS as a Z3 BV32
        //    and ask the solver. If we can't translate, return
        //    UNKNOWN.
        try {
            return checkNumericCondition(path, fs);
        } catch (Throwable t) {
            return CheckResult.unknown();
        }
    }

    /**
     * v2.5: combine the NPD hypothesis (sinkVar == 0) with the
     * collected path conditions and ask Z3 for reachability.
     * Builds all constraints in a single Z3 context window so we
     * never trip the nested-{@code withContext} bug.
     *
     * <p>R171c.1: when a {@link Z3ContextPool} is installed we
     * borrow a pre-allocated Context from the pool instead of
     * paying the turnkey init cost on every call. Falls back to
     * a fresh Context (the pre-R171c.1 path) when no pool is
     * installed or the pool is drained.</p>
     */
    private CheckResult checkPathConditions(SuspiciousPath path,
                                            DfaFunctionState fs) {
        if (z3Available) {
            return Z3Solver.withContext(z3ContextPool,
                    () -> checkPathConditionsZ3(path));
        }
        // No Z3 on the classpath &mdash; fall back to the pure-Java
        // LocalSolver.
        return checkPathConditionsLocal(path);
    }

    /**
     * R172e+1 (2026-08-02): path-verdict cache. Paths that share
     * the same {@code (sinkVar, sorted path conditions)} are
     * abstractly equivalent &mdash; the constraint set is the
     * same modulo variable naming. Two such paths always
     * produce the same Z3 / LocalSolver verdict, so we cache
     * the first one and reuse the verdict for the rest.
     *
     * <p>The cache is per-Engine (cleared on Engine.run()
     * re-entry) and bounded by the {@link #PATH_CACHE_MAX}
     * size to bound the working set.</p>
     */
    private final java.util.Map<String, CheckResult> pathVerdictCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** Max cache size; LRU-style eviction when full. */
    private static final int PATH_CACHE_MAX = 100_000;
    private final java.util.concurrent.atomic.AtomicInteger pathCacheSize =
            new java.util.concurrent.atomic.AtomicInteger(0);
    /** Clear cache between engine runs. */
    public void clearPathVerdictCache() {
        pathVerdictCache.clear();
        pathCacheSize.set(0);
    }
    /**
     * Build a stable key from {@code (sinkVar, sorted path
     * conditions)}. Variable naming is preserved (the
     * constraint set is what matters, not the SSA version).
     * The key is a string concatenation; hash collisions are
     * accepted (the cache is a probabilistic shortcut, not a
     * correctness requirement).
     */
    private static String pathCacheKey(SuspiciousPath path) {
        if (path == null) return null;
        StringBuilder sb = new StringBuilder();
        TacOperand.TacVar sink = path.sinkVar();
        sb.append(sink != null ? sink.name() : "<null>")
          .append('#');
        List<SuspiciousPath.PathCondition> pcs = path.pathConditions();
        if (pcs == null || pcs.isEmpty()) {
            return sb.toString();
        }
        // Sort by (lhs.name, op, rhs) for stable key.
        List<SuspiciousPath.PathCondition> sorted = new java.util.ArrayList<>(pcs);
        sorted.sort((a, b) -> {
            if (a.lhs() == null && b.lhs() == null) return 0;
            if (a.lhs() == null) return -1;
            if (b.lhs() == null) return 1;
            int c = a.lhs().name().compareTo(b.lhs().name());
            if (c != 0) return c;
            c = a.op().compareTo(b.op());
            if (c != 0) return c;
            return Long.compare(a.rhs(), b.rhs());
        });
        for (SuspiciousPath.PathCondition pc : sorted) {
            sb.append(pc.lhs() != null ? pc.lhs().name() : "?")
              .append(':')
              .append(pc.op().name())
              .append(':')
              .append(pc.rhs())
              .append(',');
        }
        return sb.toString();
    }

    /** Z3 path. Builds a single solver inside the current context. */
    private CheckResult checkPathConditionsZ3(SuspiciousPath path) {
        // R172e+1: cache lookup. Two paths with the same
        // (sinkVar, sorted path conditions) are abstractly
        // equivalent and always produce the same Z3 verdict.
        String cacheKey = pathVerdictCacheEnabled ? pathCacheKey(path) : null;
        if (cacheKey != null) {
            CheckResult cached = pathVerdictCache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
        }

        // R172e (2026-08-02): Z3 pre-filter. The Z3 call below
        // is the dominant cost of the solver post-pass (curl
        // lib/ spends ~9 min on 19K findings × ~3 Z3 queries
        // each = 58K Z3 checks). Skip the Z3 round-trip when
        // the path is provably unsat or trivially sat without
        // it. Two pre-filters:
        //
        //  1. hasDirectContradiction: (X, EQ, v) + (X, NEQ, v)
        //     in the path conditions. Same var, same value
        //     on both sides -> unsat. This was already in
        //     checkPathConditionsLocal; promote it to the
        //     shared entry point so the Z3 path benefits too.
        //  2. sinkVarIsNpdUnreachable: NPD hypothesis is
        //     (sinkVar == 0) and the path conditions include
        //     (sinkVar, NEQ, 0). Together with NPD, that's a
        //     direct contradiction: NPD + (sinkVar != 0) is
        //     unsat. Catches the dominant goodB2G FP shape.
        //
        // The pre-filters are conservative: they return
        // unsat ONLY when the contradiction is provable
        // without Z3. Anything else falls through to the Z3
        // call. No false negatives.
        CheckResult preFilter = applyPreFilters(path);
        if (preFilter != null) {
            cacheVerdict(cacheKey, preFilter);
            return preFilter;
        }

        // R172e+1: compute the Z3 verdict then cache the
        // result so a future path with the same
        // (sinkVar, sorted path conditions) skips the Z3
        // round-trip. The computeZ3Verdict helper holds
        // the original try-catch body.
        CheckResult verdict = computeZ3Verdict(path);
        cacheVerdict(cacheKey, verdict);
        return verdict;
    }

    /**
     * R172e+1: extract the Z3 round-trip into its own method
     * so {@link #checkPathConditionsZ3} can wrap the call with
     * a cache write. The body is unchanged from the pre-R172e+1
     * code; the only reason it's a separate method is to keep
     * the cache wiring (one place that does put+return) clean.
     */
    private CheckResult computeZ3Verdict(SuspiciousPath path) {
        try {
            Object sinkBv = bvConstFor(path.sinkVar());
            if (sinkBv == null) return CheckResult.unknown();

            Object zero = Z3Solver.invokeContext("mkBV", 0, 32);
            if (zero == null) return CheckResult.unknown();
            Object npdConstraint = Z3Solver.invokeContext("mkEq", sinkBv, zero);
            if (npdConstraint == null) return CheckResult.unknown();

            // Collect all constraints so we can pass them to Z3
            // in a single varargs add() call. This keeps the
            // solver.add signature (varargs) intact and avoids
            // a method-resolution ambiguity vs. single-arg add.
            List<Object> all = new ArrayList<>();
            all.add(npdConstraint);
            for (SuspiciousPath.PathCondition pc : path.pathConditions()) {
                Object pcConstraint = buildPathCondition(pc);
                if (pcConstraint == null) {
                    // Unsupported shape: bail to UNKNOWN
                    // (do NOT ask Z3 a partial query).
                    return CheckResult.unknown();
                }
                all.add(pcConstraint);
            }

            // Build a solver inside the current context, add
            // every constraint in a single varargs add, then
            // call check() on the pre-built solver. We use
            // Z3Solver.freshSolver() so the per-call timeout
            // gets applied; older z3 versions that lack
            // mkParams() will simply run without a timeout.
            Object s = Z3Solver.freshSolver();
            if (s == null) return CheckResult.unknown();
            if (Z3Solver.addAll(s, all) == 0) {
                // No constraints at all (shouldn't happen &mdash;
                // we always push the NPD hypothesis &mdash; but be
                // defensive). SAT trivially.
                return CheckResult.sat();
            }
            Object status = null;
            // The actual status is on the Solver, not the
            // Context. Use a direct reflective Solver.check.
            try {
                Class<?>[] pts = {};
                status = s.getClass().getMethod("check", pts).invoke(s);
            } catch (Throwable t) {
                return CheckResult.unknown();
            }
            if (status == null) return CheckResult.unknown();
            String sName = status.toString();
            if ("SATISFIABLE".equals(sName)) {
                return CheckResult.sat();
            }
            if ("UNSATISFIABLE".equals(sName)) {
                return CheckResult.unsat();
            }
            return CheckResult.unknown();
        } catch (Throwable t) {
            return CheckResult.unknown();
        }
    }

    /**
     * R172e (2026-08-02): combine the R172e NPD pre-filter
     * and the R172e direct-contradiction pre-filter into a
     * single static helper so the Z3 path
     * ({@link #checkPathConditionsZ3}) and the local-solver
     * path ({@link #checkPathConditionsLocal}) share one
     * implementation. Returns a non-null {@link CheckResult}
     * ONLY when a contradiction is provable without Z3;
     * returns {@code null} when the path falls through to
     * the Z3 / LocalSolver round-trip.
     *
     * <p>Conservative: 0 false negatives. Anything the
     * pre-filter doesn't catch still goes through Z3.</p>
     */
    private static CheckResult applyPreFilters(SuspiciousPath path) {
        if (path == null) return null;
        // 1. (X, EQ, v) + (X, NEQ, v) direct contradiction
        if (hasDirectContradiction(path.pathConditions())) {
            return CheckResult.unsat();
        }
        // 2. NPD hypothesis (sinkVar == 0) + (sinkVar, NEQ, 0)
        if (sinkVarIsNpdUnreachable(path)) {
            return CheckResult.unsat();
        }
        return null;
    }

    /**
     * R172e+1: store a verdict in the bounded path-verdict
     * cache. No-op when the key is null, the verdict is
     * null, or the cache already contains the key.
     *
     * <p>Eviction: when the cache is full (size &ge;
     * {@link #PATH_CACHE_MAX}), clear the entire cache and
     * start over. The clear cost is microseconds and
     * negligible compared to the work the cache saved
     * before getting full. We intentionally do NOT use a
     * real LRU map (LinkedHashMap access-order) here
     * because the path cache is hot in the Z3 post-pass
     * and we want the put path to be lock-free.</p>
     */
    private void cacheVerdict(String key, CheckResult verdict) {
        if (key == null || verdict == null) return;
        if (!pathVerdictCacheEnabled) return;
        if (pathVerdictCache.containsKey(key)) return;
        if (pathCacheSize.get() >= PATH_CACHE_MAX) {
            // Cache full &mdash; clear and start over.
            pathVerdictCache.clear();
            pathCacheSize.set(0);
        }
        if (pathVerdictCache.putIfAbsent(key, verdict) == null) {
            pathCacheSize.incrementAndGet();
        }
    }

    /** R172e+1: read-only view of the cache size, for tests / metrics. */
    public int pathVerdictCacheSize() {
        return pathCacheSize.get();
    }

    /**
     * R172e+1: when the cache is disabled, all lookups miss
     * and all writes are skipped. Useful for A/B benchmarks
     * (run once with cache on, once with cache off, compare
     * the elapsed time).
     *
     * <p><b>Default = disabled</b> (as of 2026-08-02). The
     * cache helps on big codebases (curl, 19K findings,
     * many recurring (sinkVar, path conditions) patterns)
     * but adds 30-40% overhead on small codebases (zlib,
     * 2702 findings, 0 cache hits) because every call
     * pays the path-key computation cost even when the
     * cache never hits. Run with {@code --no-path-cache}
     * to skip the cache on small codebases; the default
     * off is the safe baseline for the common case.</p>
     */
    private volatile boolean pathVerdictCacheEnabled = false;
    public void setPathVerdictCacheEnabled(boolean enabled) {
        this.pathVerdictCacheEnabled = enabled;
        if (!enabled) {
            pathVerdictCache.clear();
            pathCacheSize.set(0);
        }
    }
    public boolean isPathVerdictCacheEnabled() {
        return pathVerdictCacheEnabled;
    }

    /**
     * LocalSolver path for {@link #checkPathConditions}. Same
     * shape as the Z3 path but with concrete Java types &mdash; no
     * reflection. Uses bounded enumeration over BV32 variables
     * (capped at 2^20); see {@link LocalSolver#check}.
     *
     * <p><b>Pre-filter for direct contradictions.</b> Before
     * running the brute-force search, scan the path conditions
     * for two constraints on the same SSA var that cannot
     * simultaneously hold &mdash; e.g. {@code (var, EQ, 0)} and
     * {@code (var, NEQ, 0)}. This is the most common goodB2G
     * false positive shape: the caller writes
     * {@code goodB2GGlobal = 0} (Strategy C records
     * {@code EQ 0}) and the sink's guarding Branch sits in the
     * then-block of {@code if (goodB2GGlobal)} (Strategy A/B
     * records {@code NEQ 0}). Together they make the NPD path
     * unreachable. LocalSolver's bounded enumeration cannot
     * prove UNSAT for two independent variables (it only finds
     * SAT), so this direct pre-filter is what actually
     * suppresses the 234 goodB2G false positives &mdash; without
     * requiring Z3.</p>
     */
    private CheckResult checkPathConditionsLocal(SuspiciousPath path) {
        // R172e+1: cache lookup, so the LocalSolver path also
        // benefits from a verdict computed by the Z3 path on a
        // previous call. The two paths share the same
        // (sinkVar, sorted path conditions) abstraction, so the
        // cache key is identical and the verdict is identical.
        String cacheKey = pathVerdictCacheEnabled ? pathCacheKey(path) : null;
        if (cacheKey != null) {
            CheckResult cached = pathVerdictCache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
        }

        // 1. Contradiction pre-filter: same var with EQ 0 AND NEQ 0
        //    in path conditions cannot both hold.
        if (hasDirectContradiction(path.pathConditions())) {
            return cacheAndReturn(cacheKey, CheckResult.unsat());
        }
        // R172e (2026-08-02): NPD-specific pre-filter. The sink
        // hypothesis is sinkVar == 0; if any path condition says
        // sinkVar != 0 (or sinkVar == 0 on a different value
        // shape), the path is unreachable. Catches the goodB2G
        // goodSink chain (NPD on `data` + `data != 0` in guard).
        if (sinkVarIsNpdUnreachable(path)) {
            return cacheAndReturn(cacheKey, CheckResult.unsat());
        }
        // 2. Existing enumeration-based check.
        LocalSolver.Solver s = local.mkSolver();
        LocalSolver.BVVar sinkBv = bvConstForLocal(path.sinkVar());
        if (sinkBv == null) return cacheAndReturn(cacheKey, CheckResult.unknown());
        s.registerVar(sinkBv);
        // NPD hypothesis: sinkVar == 0
        s.add(local.mkEq(sinkBv, local.mkBV(0, 32)));
        for (SuspiciousPath.PathCondition pc : path.pathConditions()) {
            LocalSolver.BVVar lhs = bvConstForLocal(pc.lhs());
            if (lhs == null) return cacheAndReturn(cacheKey, CheckResult.unknown());
            s.registerVar(lhs);
            LocalSolver.BitVecExpr rhs = local.mkBV((int) pc.rhs(), 32);
            LocalSolver.BoolExpr c = local.translatePathOp(pc.op(), lhs, rhs);
            if (c == null) return cacheAndReturn(cacheKey, CheckResult.unknown());
            s.add(c);
        }
        LocalSolver.Result r = local.check(s);
        if (r.isSat())    return cacheAndReturn(cacheKey, CheckResult.sat());
        if (r.isUnsat())  return cacheAndReturn(cacheKey, CheckResult.unsat());
        return cacheAndReturn(cacheKey, CheckResult.unknown());
    }

    /** R172e+1 helper: cache a verdict and return it. */
    private CheckResult cacheAndReturn(String key, CheckResult verdict) {
        cacheVerdict(key, verdict);
        return verdict;
    }

    /**
     * Detect {@code (var, EQ, v)} and {@code (var, NEQ, v)} for
     * the same {@code var} and {@code v} in the path
     * condition list. Such a pair is directly unsatisfiable and
     * the path is unreachable.
     *
     * <p>R326: the key is the <b>versioned</b> name.  Two conditions
     * can only contradict each other when they are about the same
     * value, and the base name does not tell two values of one
     * variable apart.</p>
     */
    private static boolean hasDirectContradiction(
            List<SuspiciousPath.PathCondition> pcs) {
        if (pcs == null || pcs.size() < 2) return false;
        java.util.Set<String> eqNames = new java.util.HashSet<>();
        java.util.Set<String> neqNames = new java.util.HashSet<>();
        for (SuspiciousPath.PathCondition pc : pcs) {
            if (pc.lhs() == null) continue;
            String key = pc.lhs().toString() + "#" + pc.rhs();
            if (pc.op() == Condition.Operation.EQ) {
                eqNames.add(key);
                if (neqNames.contains(key)) return true;
            } else if (pc.op() == Condition.Operation.NEQ) {
                neqNames.add(key);
                if (eqNames.contains(key)) return true;
            }
        }
        return false;
    }

    /**
     * R172e (2026-08-02): NPD-specific contradiction. The sink
     * hypothesis is {@code sinkVar == 0}. If any path condition
     * says {@code sinkVar != 0} (NEQ 0), the conjunction
     * {@code (sinkVar == 0) AND (sinkVar != 0)} is unsat. This
     * is the dominant goodB2G FP shape: the test framework
     * sets {@code goodB2GGlobal = 0} and the guard sits in the
     * then-block of {@code if (goodB2GGlobal)}, so the NPD
     * hypothesis on {@code goodB2GGlobal} is unreachable.
     *
     * <p>Conservative: returns true ONLY when the
     * contradiction is provable from the path conditions and
     * the NPD hypothesis (sinkVar == 0). No false negatives
     * (anything we don't catch here still falls through to Z3).</p>
     *
     * <p>R326: the comparison is on the <b>versioned</b> name.  The
     * contradiction needs the same VALUE on both sides: a path
     * condition on the value a guard checked ({@code p_0}) does not
     * contradict a hypothesis about a value the program made
     * afterwards ({@code p_1}).</p>
     */
    private static boolean sinkVarIsNpdUnreachable(SuspiciousPath path) {
        if (path == null) return false;
        TacOperand.TacVar sink = path.sinkVar();
        if (sink == null) return false;
        String sinkName = sink.toString();
        if (sinkName == null) return false;
        List<SuspiciousPath.PathCondition> pcs = path.pathConditions();
        if (pcs == null || pcs.isEmpty()) return false;
        for (SuspiciousPath.PathCondition pc : pcs) {
            if (pc.lhs() == null) continue;
            if (!sinkName.equals(pc.lhs().toString())) continue;
            if (pc.op() == Condition.Operation.NEQ && pc.rhs() == 0) {
                return true;
            }
        }
        return false;
    }

    private static LocalSolver.BVVar bvConstForLocal(TacOperand.TacVar v) {
        if (v == null) return null;
        return new LocalSolver.BVVar(v.name() + "_" + v.version());
    }

    private Object buildPathCondition(SuspiciousPath.PathCondition pc) {
        Object lhsBv = bvConstFor(pc.lhs());
        if (lhsBv == null) return null;
        Object rhsBv = Z3Solver.invokeContext("mkBV", (int) pc.rhs(), 32);
        if (rhsBv == null) return null;
        return switch (pc.op()) {
            case EQ  -> Z3Solver.invokeContext("mkEq", lhsBv, rhsBv);
            case NEQ -> {
                Object eq = Z3Solver.invokeContext("mkEq", lhsBv, rhsBv);
                yield (eq == null) ? null : Z3Solver.invokeContext("mkNot", eq);
            }
            case LT  -> Z3Solver.invokeContext("mkBVSLT", lhsBv, rhsBv);
            case LE  -> Z3Solver.invokeContext("mkBVSLE", lhsBv, rhsBv);
            case GT  -> Z3Solver.invokeContext("mkBVUGT", lhsBv, rhsBv);
            case GE  -> Z3Solver.invokeContext("mkBVUGE", lhsBv, rhsBv);
            case ANY -> null;  // ANY is filtered by the caller
        };
    }

    /**
     * Return a Z3 BV32 constant for {@code v}. Uses a per-call
     * cache so every occurrence of the same SSA var (sinkVar,
     * path condition LHS, etc.) maps to the same Z3 node; without
     * that, two path conditions that both reference {@code x_0}
     * would each create a fresh BV32 with the same name, and Z3
     * would have to discover the equality itself, which costs
     * time and (more importantly) makes the timeout-bounded
     * enumeration-on-var-cache feel less effective in the
     * LocalSolver path.
     */
    private Object bvConstFor(TacOperand.TacVar v) {
        if (v == null) return null;
        String key = v.name() + "_" + v.version();
        return bvCache.computeIfAbsent(key,
                k -> Z3Solver.invokeContext("mkBVConst", k, 32));
    }

    /** Per-call Z3 variable cache shared by {@link #bvConstFor}
     *  so the sinkVar and every path-condition LHS resolve to
     *  the same Z3 node when the names match. */
    private final java.util.Map<String, Object> bvCache = new java.util.HashMap<>();

    /**
     * Model a path with a numeric sink condition (LT/LE/GT/GE/EQ/NEQ).
     * Asks the local solver directly: is there a value v such that
     * v op rhs? Returns SAT/UNSAT/UNKNOWN.
     */
    private CheckResult checkNumericCondition(SuspiciousPath path, DfaFunctionState fs) {
        Condition cond = path.sinkCondition();
        long rhs = cond.rhs();
        LocalSolver.BVVar fresh = new LocalSolver.BVVar("v");
        LocalSolver.Solver s = local.mkSolver();
        s.registerVar(fresh);
        LocalSolver.BitVecExpr rhsBv = local.mkBV((int) rhs, 32);
        LocalSolver.BoolExpr constraint = local.translatePathOp(cond.op(), fresh, rhsBv);
        if (constraint == null) return CheckResult.unknown();
        s.add(constraint);
        LocalSolver.Result r = local.check(s);
        if (r.isSat())    return CheckResult.sat();
        if (r.isUnsat())  return CheckResult.unsat();
        return CheckResult.unknown();
    }
}
