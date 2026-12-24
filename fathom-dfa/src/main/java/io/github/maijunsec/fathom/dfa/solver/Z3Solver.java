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

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.lang.reflect.Array;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * Thin wrapper around Z3's {@code Context}:
 *
 * <ol>
 *   <li>Every {@link #withContext} call opens a fresh Z3 {@code Context}.</li>
 *   <li>Translates a small subset of TAC expressions into Z3 bit-vector
 *       arithmetic.</li>
 *   <li>Provides a graceful no-op fallback when the native Z3 library
 *       cannot be loaded (or the Z3 classes are not on the classpath
 *       at all). Use {@link #isAvailable()} to check before depending
 *       on Z3.</li>
 * </ol>
 *
 * <h2>Reflection-based access</h2>
 * <p>To avoid a hard compile-time dependency on the Z3 JAR (the
 * configured Maven mirror may not have it), all Z3 types are accessed
 * reflectively via {@code Class.forName}. This lets the build pass
 * even when Z3 is missing from the classpath, and lets the verify
 * package fall back to a no-op solver at runtime. All Z3 method calls
 * go through the {@link ThreadLocal} context established by
 * {@link #withContext}; we never call them statically, because Z3's
 * Java API exposes them as <em>instance</em> methods on {@code Context}
 * (e.g. {@code ctx.mkBV(...)}), not as {@code Context.mkBV(...)}.</p>
 *
 * <h2>Timeout</h2>
 * <p>{@link #defaultTimeoutMillis()} bounds every {@code check()} call
 * so that pathological formulas cannot block the analyzer. Pass an
 * explicit timeout to {@link #withContext} for a different value.</p>
 *
 * <h2>Model extraction</h2>
 * <p>{@link SolverResult#model()} returns a structured map
 * {@code variable name -> BV32 decimal value}, extracted via
 * {@code Model.getConstInterp(...)} rather than an opaque
 * {@code Model.toString()}.</p>
 */
public final class Z3Solver {

    private static final String Z3_CTX = "com.microsoft.z3.Context";
    private static final String Z3_BVE = "com.microsoft.z3.BitVecExpr";
    private static final String Z3_BE  = "com.microsoft.z3.BoolExpr";
    private static final String Z3_EXPR = "com.microsoft.z3.Expr";
    private static final String Z3_M = "com.microsoft.z3.Model";
    private static final String Z3_S = "com.microsoft.z3.Solver";
    private static final String Z3_ST = "com.microsoft.z3.Status";
    private static final String Z3_PARAMS = "com.microsoft.z3.Params";

    private static final boolean Z3_AVAILABLE = probeAvailable();

    private static boolean probeAvailable() {
        for (String name : new String[]{Z3_CTX, Z3_BVE, Z3_BE, Z3_EXPR,
                                        Z3_M, Z3_S, Z3_ST, Z3_PARAMS}) {
            try { Class.forName(name); }
            catch (ClassNotFoundException | NoClassDefFoundError e) { return false; }
        }
        try {
            Object ctx = Class.forName(Z3_CTX).getDeclaredConstructor().newInstance();
            ((AutoCloseable) ctx).close();
            return true;
        } catch (Throwable t) { return false; }
    }

    public static boolean isAvailable() { return Z3_AVAILABLE; }

    /** Per-thread configuration: timeout in ms. Default 30s. */
    private static final ThreadLocal<Long> TIMEOUT_MS = ThreadLocal.withInitial(() -> 30_000L);

    /** Override the default 30s timeout for the current thread. */
    public static void setTimeoutMillis(long millis) {
        TIMEOUT_MS.set(millis);
    }

    /** Reset the timeout back to the default for the current thread. */
    public static void clearTimeoutMillis() {
        TIMEOUT_MS.remove();
    }

    public static long defaultTimeoutMillis() {
        return TIMEOUT_MS.get();
    }

    // ──────────── R172e+1 Z3 query budget (2026-08-02) ────────────
    //
    // Bound the worst case: a runaway loop in a checker or a
    // pathologically complex function shouldn't make the
    // analyzer hang. The default budget is Integer.MAX_VALUE
    // (no cap); the engine sets a per-(checker, function)
    // cap before each dispatch via {@link #setZ3QueryBudget}.
    //
    // The counter is global (NOT per-thread) so that bbPool
    // workers' Z3 calls all decrement from the same budget.
    // This means the budget is for the WHOLE engine run, not
    // per-thread. To get per-(checker, function) semantics,
    // the engine must save the current counter, set the
    // budget, run the (checker, function), then restore.
    //
    // Query semantics: a "query" is one call to
    // {@link #freshSolver}. The constant-build calls
    // (mkBV, mkEq, etc.) are not counted because they're
    // microseconds; the check() is the expensive one and
    // freshSolver() is the natural boundary for it.
    private static final java.util.concurrent.atomic.AtomicInteger z3QueryCount =
            new java.util.concurrent.atomic.AtomicInteger(0);
    private static final java.util.concurrent.atomic.AtomicInteger z3QueryBudget =
            new java.util.concurrent.atomic.AtomicInteger(Integer.MAX_VALUE);
    // R181 (2026-08-03): per-(checker, fn) Z3 query budget.
    // The thread-local budget OVERRIDES the global budget
    // when set (more restrictive). The engine saves the
    // current per-thread budget at the start of each
    // checker dispatch, sets the per-(checker, fn) cap,
    // and restores after. This bounds the worst case
    // where a single checker+function pair blows the
    // global budget before other (checker, fn) pairs
    // can run.
    //
    // The thread-local counter is incremented by every
    // successful query consumed on the current thread.
    // The thread-local budget is the cap; the engine
    // resets it to MAX_VALUE (the default) at the end
    // of each dispatch to ensure the next dispatch sees
    // a fresh budget.
    private static final ThreadLocal<java.util.concurrent.atomic.AtomicInteger>
            z3QueryCountByThread = ThreadLocal.withInitial(
                    () -> new java.util.concurrent.atomic.AtomicInteger(0));
    private static final ThreadLocal<Integer>
            z3QueryBudgetByThread = ThreadLocal.withInitial(
                    () -> Integer.MAX_VALUE);

    /**
     * R172e+1: read the cumulative Z3 query count. Use
     * {@link #resetZ3QueryCount} at the start of an engine
     * run to make the count meaningful.
     */
    public static int getZ3QueryCount() {
        return z3QueryCount.get();
    }

    /**
     * R172e+1: reset the cumulative counter to 0. Call
     * this at the start of each engine run.
     */
    public static void resetZ3QueryCount() {
        z3QueryCount.set(0);
    }

    /**
     * R258 (2026-12-09): reset the global query budget to
     * its default (no cap). Call this at the start of each
     * engine run, next to {@link #resetZ3QueryCount()}.
     *
     * <p>The budget is a static that lives as long as the
     * JVM, so a run that inherits a small budget from
     * whatever ran before it queries Z3 only that many
     * times and then stops finding anything - the whole run
     * silently reports fewer findings, and the number depends
     * on what else the JVM ran. The counter was reset per run
     * but the budget was not, so the two did not match.</p>
     */
    public static void resetZ3QueryBudget() {
        z3QueryBudget.set(Integer.MAX_VALUE);
    }

    /**
     * R172e+1: set the per-run Z3 query budget. When the
     * cumulative count exceeds the budget, {@link #freshSolver}
     * returns {@code null} so callers fall through to the
     * no-finding path. Default is {@code Integer.MAX_VALUE}
     * (no cap).
     */
    public static void setZ3QueryBudget(int budget) {
        z3QueryBudget.set(budget);
    }

    /** R172e+1: read the current budget. */
    public static int getZ3QueryBudget() {
        return z3QueryBudget.get();
    }

    // ──────────── R181 per-(checker, fn) Z3 budget (2026-08-03) ────────────
    //
    // The global budget is a coarse defense against
    // worst-case Z3 blow-ups. The per-(checker, fn)
    // budget is a finer defense: it ensures no single
    // (checker, function) pair can starve all the others.
    // Default = MAX_VALUE (no cap). The engine sets the
    // per-thread budget at the start of each dispatch.

    /**
     * R181: set the per-thread Z3 query budget. The
     * per-thread budget OVERRIDES the global budget
     * when set (more restrictive). Returns the previous
     * value so the caller can restore it after dispatch.
     *
     * <p>Used by {@code AnalysisEngine.dispatchCheckerHook}
     * to set a per-(checker, function) cap before each
     * checker hook runs on a ForkJoinPool worker.</p>
     */
    public static int setThreadZ3QueryBudget(int budget) {
        int prev = z3QueryBudgetByThread.get();
        z3QueryBudgetByThread.set(budget);
        return prev;
    }

    /**
     * R181: read the current per-thread Z3 query budget.
     * Used by tests to verify the engine's dispatch-hook
     * wrapping.
     */
    public static int getThreadZ3QueryBudget() {
        return z3QueryBudgetByThread.get();
    }

    /**
     * R181: read the per-thread Z3 query count (queries
     * consumed on the current thread since the last
     * {@link #resetThreadZ3QueryCount}).
     */
    public static int getThreadZ3QueryCount() {
        return z3QueryCountByThread.get().get();
    }

    /**
     * R181: reset the per-thread Z3 query counter to 0.
     * Call at the start of each (checker, function)
     * dispatch so the per-(checker, fn) budget is fresh.
     */
    public static void resetThreadZ3QueryCount() {
        z3QueryCountByThread.get().set(0);
    }

    /**
     * R172e+1: try to consume one Z3 query slot. Returns
     * {@code true} when the budget is not yet exceeded,
     * {@code false} when the budget is exhausted. The
     * counter is incremented only when consumption
     * succeeds.
     *
     * <p>R181: also check the per-thread budget (more
     * restrictive when set). The per-thread budget is
     * set by the engine at the start of each
     * (checker, function) dispatch and reset after, so
     * a single (checker, fn) pair can't blow the global
     * budget and starve the rest of the run.</p>
     */
    private static boolean tryConsumeZ3Query() {
        // Per-thread budget first (more restrictive).
        int threadBudget = z3QueryBudgetByThread.get();
        if (threadBudget != Integer.MAX_VALUE) {
            int threadCount = z3QueryCountByThread.get().get();
            if (threadCount >= threadBudget) {
                return false;
            }
        }
        // Then global budget.
        if (z3QueryCount.get() >= z3QueryBudget.get()) {
            return false;
        }
        z3QueryCount.incrementAndGet();
        z3QueryCountByThread.get().incrementAndGet();
        return true;
    }

    /**
     * Run {@code body} with a fresh Z3 {@code Context} installed on the
     * current thread. The context is closed (and the {@link ThreadLocal}
     * cleared) in a {@code finally} block so callers cannot leak. When Z3
     * is not on the classpath, the body runs without a context and Z3
     * operations return null — callers must handle that case.
     */
    public static <R> R withContext(Supplier<R> body) {
        if (!Z3_AVAILABLE) return body.get();
        try (AutoCloseable ctx = newContext()) {
            CURRENT.set(ctx);
            try { return body.get(); }
            finally { CURRENT.remove(); }
        } catch (Exception e) {
            throw new RuntimeException("Z3 context failed: " + e.getMessage(), e);
        }
    }

    /**
     * R171c.1: pool-aware overload. Borrows a {@code Context} from
     * {@code pool}, runs {@code body}, and returns the Context to
     * the pool. Pre-R171c.1 every call paid the turnkey init
     * cost; with a pool we pay it once, up front, off the
     * critical path.
     *
     * <p>When the pool is drained, this falls back to allocating
     * a fresh Context (the pre-R171c.1 behaviour) and closing it
     * after {@code body} returns; see
     * {@link Z3ContextPool#borrowContext}.</p>
     *
     * <p>When {@code pool} is {@code null}, this is equivalent to
     * {@link #withContext(Supplier)} (allocates + closes per
     * call).</p>
     */
    public static <R> R withContext(Z3ContextPool pool, Supplier<R> body) {
        if (pool == null) return withContext(body);
        if (!Z3_AVAILABLE) return body.get();
        AutoCloseable ctx = pool.borrowContext();
        if (ctx == null) return body.get();   // no Z3, body is responsible for the no-context case
        boolean needsReturn = true;
        try {
            CURRENT.set(ctx);
            return body.get();
        } catch (Throwable t) {
            // Close on the error path &mdash; we own the borrow
            // even when body() throws, but returnContext handles
            // the "borrowed from a drained pool" case by closing
            // rather than offering back.
            needsReturn = true;
            throw t;
        } finally {
            CURRENT.remove();
            if (needsReturn) pool.returnContext(ctx);
        }
    }

    private static AutoCloseable newContext() throws Exception {
        return (AutoCloseable) Class.forName(Z3_CTX).getDeclaredConstructor().newInstance();
    }

    private static final ThreadLocal<Object> CURRENT = new ThreadLocal<>();

    private static Object currentCtx() { return CURRENT.get(); }

    /**
     * Call an instance method on the current {@code Context}.
     *
     * <p>Parameter types are resolved in the <b>Z3 class loader</b> (the
     * loader that loaded the {@code Context} instance), not the system
     * loader. The previous version used
     * {@code Z3Solver.class.getClassLoader()} for parameter type
     * resolution, which silently produced {@code NoSuchMethodException}
     * for every typed Z3 overload (e.g. {@code mkBVAdd(BitVecExpr,
     * BitVecExpr)}) under z3-turnkey: the parameter type lookup
     * collapsed to the concrete {@code BitVecNum} subclass loaded by
     * z3's child loader, while the lookup target was the abstract
     * {@code BitVecExpr} interface loaded by the same child loader, so
     * the {@code Class} objects were identity-equal but the
     * {@code getMethod} argument-type check failed. {@link TacToZ3}'s
     * BinaryOp translation depended on this path and therefore
     * returned null for every arithmetic op. Resolving the parameter
     * types in the Z3 loader (so the interface class is the same
     * {@code Class} object the method's declared parameter types come
     * from) restores the typed lookup.</p>
     */
    private static Object invokeOnContext(String name, Object... args) {
        try {
            Object ctx = currentCtx();
            if (ctx == null) return null;
            ClassLoader z3Loader = ctx.getClass().getClassLoader();
            Class<?>[] pts = paramTypesInLoader(args, z3Loader);
            // Look up the method on com.microsoft.z3.Context
            // itself (loaded by the z3 class loader), not on
            // ctx.getClass(). Otherwise, when z3-turnkey uses a
            // child class loader, primitive parameters like int
            // come from the system loader and won't match the
            // Context's declared signatures, and getMethod throws
            // NoSuchMethodException even though the method
            // exists.
            Class<?> ctxClass = Class.forName(Z3_CTX, true, z3Loader);
            return ctxClass.getMethod(name, pts).invoke(ctx, args);
        } catch (Exception e) {
            throw new RuntimeException("Z3 context call failed: "
                    + name + ": " + e.getMessage(), e);
        }
    }

    /**
     * Public context-method invocation. Same semantics as
     * {@link #invokeOnContext} but visible to {@link TacToZ3}
     * and the symbolic interpreter so they can build Z3 expressions
     * without re-implementing the class-loader dance. Returns
     * {@code null} if there is no current context (i.e. the caller
     * forgot to wrap the call in {@link #withContext}).
     */
    public static Object invokeContext(String name, Object... args) {
        return invokeOnContext(name, args);
    }

    /**
     * Invoke a varargs Z3 method (e.g. {@code mkAnd},
     * {@code mkOr}, {@code Solver.add}) with a list of
     * pre-built arguments. Z3's Java API declares these as
     * {@code mkAnd(Expr<BoolSort>...)} etc., which the JVM
     * represents as a method taking a single {@code Expr[]}
     * parameter. The reflective {@code getMethod} lookup
     * against the raw {@code Expr.class, Expr.class, ...}
     * never matches because there is no fixed-arity overload
     * &mdash; we have to pass an {@code Expr[]} array as the
     * sole argument.
     *
     * <p>Returns {@code null} when no current context is
     * available, when the varargs list is empty (a no-op for
     * the varargs methods we use), or when the reflective
     * lookup fails. Callers that need to distinguish "no
     * constraints" from "lookup failed" can use the
     * non-varargs {@link #invokeContext} entry point directly
     * with their own bookkeeping.</p>
     *
     * <p>The implementation iterates over all declared methods
     * of {@code Context} (including inherited ones) and picks
     * the one whose JVM-level signature matches
     * {@code (Expr[])} (the varargs form). This is more
     * permissive than {@code getMethod(name, Expr[].class)}
     * because z3-turnkey's child class loader may load
     * {@code Expr[]} as a different {@code Class} object than
     * the one the test code references, even though both are
     * "the same array type". The scan is bounded to a small
     * number of candidate methods (we filter by name) so the
     * loop is cheap.</p>
     */
    public static Object invokeVarargsContext(String name, java.util.List<?> args) {
        Object ctx = currentCtx();
        if (ctx == null || args == null || args.isEmpty()) return null;
        try {
            ClassLoader z3Loader = ctx.getClass().getClassLoader();
            Class<?> exprCls;
            try {
                exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            } catch (Throwable t) {
                exprCls = args.get(0).getClass();
            }
            Object arr = java.lang.reflect.Array.newInstance(exprCls, args.size());
            for (int i = 0; i < args.size(); i++) {
                java.lang.reflect.Array.set(arr, i, args.get(i));
            }
            Class<?> ctxClass = Class.forName(Z3_CTX, true, z3Loader);
            // Find the varargs method: declared with a single
            // array parameter whose component type is
            // assignable from Expr (or equal to a known z3
            // sub-type).
            for (java.lang.reflect.Method m : ctxClass.getMethods()) {
                if (!m.getName().equals(name)) continue;
                if (!m.isVarArgs()) continue;
                Class<?>[] pts = m.getParameterTypes();
                if (pts.length != 1) continue;
                Class<?> compType = pts[0].getComponentType();
                if (compType == null) continue;
                if (compType.isAssignableFrom(exprCls)) {
                    return m.invoke(ctx, arr);
                }
            }
            // Last-resort fallback: try getMethod with the
            // exact array type. Some Z3 versions package the
            // varargs form as a single-arg method and the
            // getMethods scan above may miss it on classes
            // loaded through child loaders.
            return ctxClass.getMethod(name, arr.getClass()).invoke(ctx, arr);
        } catch (Throwable t) {
            return null;
        }
    }

    /** Call an instance method on an arbitrary receiver. */
    private static Object invoke(Object target, String name, Object... args) {
        try {
            ClassLoader z3Loader = target.getClass().getClassLoader();
            Class<?>[] pts = paramTypesInLoader(args, z3Loader);
            return target.getClass().getMethod(name, pts).invoke(target, args);
        } catch (Exception e) {
            throw new RuntimeException("Z3 call failed: "
                    + target.getClass().getSimpleName() + "." + name
                    + ": " + e.getMessage(), e);
        }
    }

    private static Class<?>[] paramTypesForCurrentCtx(Object[] args) {
        Object ctx = currentCtx();
        ClassLoader loader = ctx == null
                ? Z3Solver.class.getClassLoader()
                : ctx.getClass().getClassLoader();
        return paramTypesInLoader(args, loader);
    }

    /**
     * Resolve parameter types so they belong to the same class
     * loader as the method receiver. This is critical when the
     * Z3 types come from z3-turnkey's child class loader:
     * otherwise a {@code BoolExpr} argument from z3's loader
     * does not match the {@code BoolExpr.class} parameter
     * declared on the receiver method (which is also loaded by
     * z3's loader), and {@code getMethod} reports
     * {@code NoSuchMethodException}.
     *
     * <h3>R6.1: generic-type erasure</h3>
     *
     * <p>Z3's Java API declares methods with parameter types
     * like {@code mkBVAdd(Expr<BitVecSort>, Expr<BitVecSort>)},
     * {@code mkEq(Expr<?>, Expr<?>)}, and
     * {@code mkNot(Expr<BoolSort>)}. At the JVM level generics
     * are erased, so the runtime parameter type is the raw
     * {@code com.microsoft.z3.Expr} (or {@code Object} when the
     * bound is generic). Using a more specific type
     * ({@code BitVecExpr}, {@code BoolExpr}) for the reflective
     * lookup will fail to find the method because the method's
     * declared formal parameter type is the raw {@code Expr}
     * (or {@code Object} for the wildcard form), not the
     * concrete subclass.</p>
     *
     * <p>The previous version preferred {@code BitVecExpr} /
     * {@code BoolExpr} for the lookup, which silently produced
     * {@code NoSuchMethodException} against z3 4.14's
     * generics-typed API and caused {@code TacToZ3.instruction}
     * to return null for every BinaryOp. R6.1 reverses the
     * priority: it always tries the raw {@code com.microsoft.z3.Expr}
     * first (matching the JVM-level signature), and only falls
     * back to the concrete subclass if the {@code Expr} lookup
     * fails &mdash; the concrete-subclass path is preserved for
     * older Z3 builds (pre-4.8) that did not use the generic
     * {@code Expr<Sort>} form.</p>
     */
    private static Class<?>[] paramTypesInLoader(Object[] args, ClassLoader loader) {
        Class<?>[] pts = new Class<?>[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            if (a == null)         pts[i] = Object.class;
            else if (a instanceof Integer) pts[i] = int.class;
            else if (a instanceof Long)    pts[i] = long.class;
            else if (a instanceof Boolean)  pts[i] = boolean.class;
            else if (a instanceof Double)   pts[i] = double.class;
            else {
                String name = a.getClass().getName();
                if (name.startsWith("com.microsoft.z3.")) {
                    // Prefer the raw Expr class — matches the
                    // JVM-level signature of the generic
                    // Expr<Sort> parameters Z3 declares.
                    try {
                        Class<?> exprCls = Class.forName(
                                "com.microsoft.z3.Expr", false, loader);
                        pts[i] = exprCls;
                        continue;
                    } catch (Throwable t) { /* fall through */ }
                    // Fallback: try the concrete subclass.
                    // Older Z3 versions declared methods
                    // directly against the concrete type
                    // (e.g. mkBVAdd(BitVecExpr, BitVecExpr))
                    // so the lookup against the subclass
                    // succeeds there.
                    try {
                        pts[i] = Class.forName(name, false, loader);
                        continue;
                    } catch (Throwable t) { /* fall through */ }
                    // Last-ditch: use whatever class the
                    // argument's getClass() returns. This
                    // usually fails the getMethod() lookup but
                    // gives us a deterministic error.
                    pts[i] = a.getClass();
                } else {
                    try {
                        pts[i] = Class.forName(name, false, loader);
                    } catch (Throwable t) {
                        pts[i] = a.getClass();
                    }
                }
            }
        }
        return pts;
    }

    private static Object enumValue(String name) {
        try {
            Class<?> c = Class.forName(Z3_ST);
            @SuppressWarnings({"unchecked", "rawtypes"})
            Object e = Enum.valueOf((Class<Enum>) c, name);
            return e;
        } catch (Exception e) { throw new RuntimeException(e); }
    }

    public static Object translateOperand(TacOperand op, Map<String, Object> varCache) {
        // R109: BV32 default for backwards compatibility.
        // Use translateOperand(op, varCache, 64) for 8-byte types.
        return translateOperand(op, varCache, 32);
    }

    /**
     * R109: bit-width-aware translateOperand. The pre-R109
     * implementation hard-coded a 32-bit bitvector for every
     * operand, which silently truncated any 64-bit value
     * (e.g. {@code mkBV(LLONG_MIN, 32) = 0}, {@code mkBV(LLONG_MAX, 32) = -1}).
     * The CWE-191 {@code int64_t} family saw 213 FN in R108
     * because Z3's BV32 model can pick data = INT_MIN but the
     * underflow {@code data - 1 < INT_MIN} is satisfied by
     * data = LLONG_MIN in the C semantic; the BV32 model never
     * sees the 64-bit underflow. With a 64-bit bitvector the
     * Z3 query correctly identifies the SAT model.
     *
     * <p>The {@code bitWidth} argument is passed straight to
     * {@code mkBV} / {@code mkBVConst} / {@code mkBitVecSort};
     * any value supported by the underlying Z3 binding
     * (typically 32 or 64) works.</p>
     */
    public static Object translateOperand(TacOperand op,
                                          Map<String, Object> varCache,
                                          int bitWidth) {
        if (!Z3_AVAILABLE) return null;
        if (op instanceof TacOperand.TacConst con) {
            Object v = con.value();
            long value = 0L;
            if (v instanceof Long l)       value = l;
            else if (v instanceof Integer i) value = i.longValue();
            else if (v instanceof Boolean b) value = b ? 1L : 0L;
            else if (v instanceof Character ch) value = (long) ch;
            if (bitWidth == 64) {
                return invokeOnContext("mkBV", value, 64);
            }
            return invokeOnContext("mkBV", (int) (value & 0xFFFFFFFFL), 32);
        }
        if (op instanceof TacOperand.TacVar v) {
            String key = v.name() + "_" + v.version();
            return varCache.computeIfAbsent("bw" + bitWidth + ":" + key, k -> {
                Object z = invokeOnContext("mkBVConst", key, bitWidth);
                if (z == null) {
                    Object sort = invokeOnContext("mkBitVecSort", bitWidth);
                    if (sort != null) {
                        z = invokeOnContext("mkConst", sort, key);
                    }
                }
                return z;
            });
        }
        return invokeOnContext("mkBV", 0, bitWidth);
    }

    /**
     * Solve a conjunction of constraints on the current context's solver.
     * Returns SAT/UNSAT/UNKNOWN/UNAVAILABLE with a structured model when
     * SAT. Pass at least one constraint; an empty list returns SAT with
     * no model (caller can short-circuit).
     */
    public static SolverResult check(Object... constraints) {
        if (!Z3_AVAILABLE) return SolverResult.unavailable();
        try {
            Object s = invokeOnContext("mkSolver");
            if (s == null) return SolverResult.unknown();
            // Apply per-call timeout.
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) {
                // timeout not set; proceed without it.
            }
            // Add constraints. Solver.add(Expr<BoolSort>...) is a
            // varargs method; reflective lookup must use the array
            // type, not the element type, and the call must pass
            // the array as a single argument. We resolve the array
            // element type via the target's class loader so the
            // match succeeds even when z3 classes are loaded by
            // z3-turnkey's child class loader.
            java.util.List<Object> cs = new java.util.ArrayList<>();
            for (Object c : constraints) if (c != null) cs.add(c);
            if (!cs.isEmpty()) {
                ClassLoader z3Loader = s.getClass().getClassLoader();
                Class<?> elemCls;
                try {
                    elemCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
                } catch (Throwable t) {
                    elemCls = cs.get(0).getClass();
                }
                Object arr = java.lang.reflect.Array.newInstance(elemCls, cs.size());
                for (int i = 0; i < cs.size(); i++) {
                    java.lang.reflect.Array.set(arr, i, cs.get(i));
                }
                try {
                    s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
                } catch (NoSuchMethodException nsm) {
                    for (Object c : cs) invoke(s, "add", c);
                }
            }
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                return SolverResult.sat(extractModel(m));
            }
            if (status == enumValue("UNSATISFIABLE")) {
                return SolverResult.unsat();
            }
            return SolverResult.unknown();
        } catch (Exception e) {
            System.err.println("[Z3Solver.check] EX: " + e);
            e.printStackTrace();
            return SolverResult.unknown();
        }
    }

    public static String checkUgeOverflow(Object index, long limit, String modelSummary) {
        return checkUgeOverflow(index, limit, java.util.List.of(), modelSummary);
    }

    /** R62: signed-comparison variant — see TacToZ3.checkUgeOverflow for rationale. */
    public static String checkUgeOverflow(Object index, long limit,
                                          java.util.List<Object> pathConstraints,
                                          String modelSummary,
                                          boolean useSigned) {
        if (!Z3_AVAILABLE || index == null) return null;
        try {
            int lim = (int) (limit & 0xFFFFFFFFL);
            Object limBv = invokeOnContext("mkBV", lim, 32);
            // R62: choose signed or unsigned based on the
            // C-level signedness of the comparison.
            Object cmp = invokeOnContext(useSigned ? "mkBVSLT" : "mkBVULT", index, limBv);
            Object overflow = invokeOnContext("mkNot", cmp);
            Object s = invokeOnContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (pathConstraints != null) {
                for (Object pc : pathConstraints) {
                    if (pc != null) all.add(pc);
                }
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * Path-aware variant of {@link #checkUgeOverflow(Object, long, String)}.
     * Asks Z3 "is there a value of {@code index} that is &ge; {@code limit}
     * AND satisfies every path constraint in {@code pathConstraints}?".
     * The constraints are Z3 {@code BoolExpr}s already built in the
     * current context; the caller is responsible for ensuring they
     * reference the same SSA variables as {@code index}.
     *
     * <p>This is the right entry point for a guard such as
     * <pre>
     *   if (i &lt; n) { arr[i]; }
     * </pre>
     * The branch's condition is collected by the checker and added to
     * the solver. Without the path constraint, Z3 would happily pick
     * {@code i = 0xFFFFFFFF} as the witness for {@code i &ge; n} and
     * report a false positive. With the constraint, the query becomes
     * <em>is there an i such that i &ge; n AND i &lt; n?</em> &mdash;
     * trivially UNSAT, so the finding is suppressed.</p>
     *
     * <p>Null or empty {@code pathConstraints} is treated identically
     * to the no-constraint overload. Each constraint is checked for
     * non-null before being added; nulls are silently dropped so a
     * partially-translated constraint list does not poison the query.</p>
     */
    public static String checkUgeOverflow(Object index, long limit,
                                          java.util.List<Object> pathConstraints,
                                          String modelSummary) {
        if (!Z3_AVAILABLE || index == null) return null;
        try {
            // Build a BitVecNum for the limit so it matches the
            // type of `index` (BitVecExpr) in mkBVULT. The original
            // code passed the int limit directly, but z3's
            // mkBVULT signature is mkBVULT(BitVecExpr, BitVecExpr),
            // so the int had to be lifted to a 32-bit constant.
            //
            // R56-revert: kept unsigned `mkBVULT` (the historical
            // choice). The C array index `i` is semantically a
            // signed int but a negative index is still a real
            // OOB (e.g. `arr[-1]` reads before the array). Z3's
            // 32-bit unsigned-vs-signed semantics are different:
            //   * unsigned overflow: OOB iff i u>= bound
            //     (allows Z3 to pick a negative value like
            //     0xFFFFFFFF as a witness, matching the C
            //     semantic that arr[-1] is OOB).
            //   * signed overflow: OOB iff i s>= bound
            //     (rejects negative values, but then arr[-1]
            //     becomes a missed detection).
            // For the Cwe191/R58-style "range analysis knows i is
            // in [0, bound)" we'll later add an explicit
            // `i s>= 0` precondition when the analyzer can prove
            // it. Until then, keep the unsigned check so we don't
            // lose TPs.
            int lim = (int) (limit & 0xFFFFFFFFL);
            Object limBv = invokeOnContext("mkBV", lim, 32);
            Object ult = invokeOnContext("mkBVULT", index, limBv);
            Object overflow = invokeOnContext("mkNot", ult);
            Object s = invokeOnContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) {
                // proceed without timeout
            }
            // Collect the overflow predicate plus every path
            // constraint into a single varargs add() call. Z3's
            // Solver.add(Expr...[]) is varargs; passing each item
            // as a separate add() call also works but the solver
            // has to re-scan the assertion set on every check().
            // One shot is cheaper and matches the klee pattern of
            // "all constraints go in at once".
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (pathConstraints != null) {
                for (Object pc : pathConstraints) {
                    if (pc != null) all.add(pc);
                }
            }
            // mkBVULT returns BoolExpr; add as a varargs constraint.
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? ""
                        : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * R58: signed less-than query. Asks Z3 "is there a
     * value of {@code result} strictly less than
     * {@code typeMin} AND satisfying every constraint in
     * {@code defConstraints}?". Used by the CWE-191
     * underflow detector.
     *
     * <p>Example: for the BAD pattern
     * {@code data = CHAR_MIN; result = data - 1;}, the
     * caller builds a Z3 expression {@code result = data -
     * 1} and a def-constraint {@code data = -128}. The
     * query is: exists data, result. data = -128 AND
     * result = data - 1 AND result s< -128. Z3 returns
     * SAT (data = -128 → result = -129 < -128).</p>
     */
    public static String checkSlt(Object result, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary) {
        return checkSlt(result, typeMin, defConstraints, modelSummary, 32);
    }

    /**
     * R109: 64-bit variant of {@link #checkSlt}. The pre-R109
     * implementation hard-coded BV32 for the limit
     * ({@code int lim = (int) (typeMin & 0xFFFFFFFFL);}) which
     * silently truncated 64-bit signed mins to 32 bits. The
     * CWE-191 {@code int64_t} family saw 213 FN because the
     * underflow query for {@code data - 1} could not pick
     * {@code data = LLONG_MIN} in the BV32 model (BV32 has
     * no such value). With BV64 the query is correct and
     * the SAT model is found.
     */
    public static String checkSlt(Object result, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth) {
        return checkSlt(result, typeMin, defConstraints, modelSummary, bitWidth, true);
    }

    /**
     * R460-13b (2026-08-12): signed-greater-than check
     * symmetric to {@link #checkSlt}. Asks Z3 "is there
     * a value of the symbolic operand that makes
     * {@code result} strictly greater than
     * {@code typeMax} at the given bit width?".
     *
     * <p>Used by the CWE-190 overflow detector to ask
     * "is there an input that makes {@code lhs + rhs}
     * (or {@code lhs * rhs}) exceed the signed type's
     * maximum?". Returns a Z3 model summary if SAT,
     * {@code null} otherwise.</p>
     *
     * <p>The hypothesis is {@code mkBVSGT(result, typeMax)}
     * (no {@code mkNot}) — the polarity is correct for
     * the CWE-190 case. For BV32 with typeMax =
     * 0x7FFFFFFF, the only value satisfying
     * {@code result sgt 0x7FFFFFFF} is
     * {@code 0x80000000} (signed wrap from positive to
     * negative).</p>
     */
    public static String checkSgt(Object result, long typeMax,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth) {
        if (!Z3_AVAILABLE || result == null) return null;
        try {
            Object limBv = bitWidth == 64
                    ? invokeOnContext("mkBV", typeMax, 64)
                    : invokeOnContext("mkBV", (int) (typeMax & 0xFFFFFFFFL), 32);
            Object sgt = invokeOnContext("mkBVSGT", result, limBv);
            if (sgt == null) return null;
            Object s = invokeOnContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(sgt);
            if (defConstraints != null) {
                for (Object c : defConstraints) if (c != null) all.add(c);
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * R437 (2026-08-10): sound same-width underflow check
     * via {@code mkBVSubNoUnderflow}. Used by the CWE-191
     * {@code checkUnderflow} call site when the BinaryOp
     * source type is the SAME-WIDTH as the result type
     * (e.g. {@code int data; int result = data - 1;}).
     *
     * <p>The polarity-corrected hypothesis
     * {@code result s< typeMin} (used by the narrowing
     * case via {@link #checkSlt} with
     * {@code narrowingSource=true}) is sound for the
     * NARROWING case because the source type's signed
     * min is the right bound: BV32 wrap of a {@code char}
     * source's min ({@code -128} - 1 = {@code -129}) is
     * correctly {@code s< -128}. But for the SAME-WIDTH
     * case, BV32 wrap of {@code INT_MIN - 1 = INT_MAX}
     * is NOT {@code s< INT_MIN}, so the polarity-corrected
     * query is UNSAT for the BAD case and the finding
     * is silently suppressed.</p>
     *
     * <p>The proper Z3 predicate for the same-width case
     * is the C-UB-aware
     * {@code mkBVSubNoUnderflow(leftBv, rightBv, true)},
     * which is true iff {@code left - right} does NOT
     * signed-overflow at the bit width. The underflow
     * hypothesis is the negation:
     * {@code !mkBVSubNoUnderflow(leftBv, rightBv, true)}.
     * For the BAD case {@code data = INT_MIN; data - 1}:
     * Z3 picks {@code data = INT_MIN}, the BV32 wrap is
     * {@code INT_MAX}, {@code mkBVSubNoUnderflow} returns
     * false, the hypothesis is true, Z3 returns SAT, the
     * caller fires. For the GOOD B2G case
     * {@code if (data > 0) data - 1}: the path condition
     * constrains data ≥ 1, Z3 picks {@code data = 1}, the
     * subtraction gives 0, {@code mkBVSubNoUnderflow}
     * returns true, the hypothesis is false, Z3 returns
     * UNSAT, the caller suppresses.</p>
     *
     * <p>The path-conditions collection in
     * {@code IntegerOverflowChecker.doUnderflowQuery} is
     * shared with the {@link #checkSlt} path, so the
     * same guarding {@code if (data > X)} style check
     * that suppresses GOOD B2G for the narrowing case
     * also suppresses GOOD B2G here.</p>
     */
    public static String checkSltSameWidth(Object leftBv, Object rightBv,
                                           int bitWidth,
                                           java.util.List<Object> defConstraints,
                                           String modelSummary) {
        if (!Z3_AVAILABLE || leftBv == null || rightBv == null) return null;
        try {
            // mkBVSubNoUnderflow(a, b, signed) — true iff
            // `a - b` does not signed-overflow at bitWidth.
            // Z3 Context must be set up via withContext(...)
            // (the same path checkSlt uses). The underflow
            // hypothesis is the negation:
            //   !mkBVSubNoUnderflow(left, right, true)
            Object noUnderflow = invokeContext(
                    "mkBVSubNoUnderflow", leftBv, rightBv, true);
            if (noUnderflow == null) return null;
            Object overflow = invokeContext("mkNot", noUnderflow);
            if (overflow == null) return null;
            Object s = invokeContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (defConstraints != null) {
                for (Object c : defConstraints) if (c != null) all.add(c);
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * R460-13d (2026-08-12): same-width overflow check
     * for PLUS. Symmetric to {@link #checkSltSameWidth}.
     * Asks Z3 "does {@code left + right} signed-overflow
     * at {@code bitWidth}?" via {@code mkBVAddNoOverflow}.
     * This is the right predicate for the same-width
     * PLUS case (e.g. {@code int data; int result =
     * data + 1;}) because the BV32 wrap of
     * {@code INT_MAX + 1 = INT_MIN} is NOT
     * {@code s> INT_MAX} (so the result-sgt polarity-
     * corrected check returns UNSAT for the BAD case
     * and silently suppresses the finding). The
     * {@code mkBVAddNoOverflow} predicate correctly
     * detects the wrap.
     */
    public static String checkSgtSameWidth(Object leftBv, Object rightBv,
                                           int bitWidth,
                                           java.util.List<Object> defConstraints,
                                           String modelSummary) {
        if (!Z3_AVAILABLE || leftBv == null || rightBv == null) return null;
        try {
            Object noOverflow = invokeContext(
                    "mkBVAddNoOverflow", leftBv, rightBv, true);
            if (noOverflow == null) return null;
            Object overflow = invokeContext("mkNot", noOverflow);
            if (overflow == null) return null;
            Object s = invokeContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (defConstraints != null) {
                for (Object c : defConstraints) if (c != null) all.add(c);
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * R460-13d (2026-08-12): same-width overflow check
     * for MULT. Symmetric to {@link #checkSgtSameWidth}.
     * Asks Z3 "does {@code left * right} signed-overflow
     * at {@code bitWidth}?" via {@code mkBVMulNoOverflow}.
     */
    public static String checkMultOverflow(Object leftBv, Object rightBv,
                                            int bitWidth,
                                            java.util.List<Object> defConstraints,
                                            String modelSummary) {
        if (!Z3_AVAILABLE || leftBv == null || rightBv == null) return null;
        try {
            Object noOverflow = invokeContext(
                    "mkBVMulNoOverflow", leftBv, rightBv, true);
            if (noOverflow == null) return null;
            Object overflow = invokeContext("mkNot", noOverflow);
            if (overflow == null) return null;
            Object s = invokeContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (defConstraints != null) {
                for (Object c : defConstraints) if (c != null) all.add(c);
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * R409: 6-arg overload with a `narrowingSource` flag
     * (default `true` in the 5-arg overload). When the
     * source type is NARROWER than the BinaryOp result
     * type (e.g. `char data; int result = data - 1`),
     * the polarity-corrected hypothesis `result s<
     * typeMin` correctly distinguishes the BAD case
     * (BV32 wrap of `data - 1` for `data = CHAR_MIN` is
     * `CHAR_MIN - 1 = -129`, which is `s< CHAR_MIN` →
     * SAT → fire) from the GOOD B2G case (guarded by
     * `data > CHAR_MIN` so `data - 1 ≥ CHAR_MIN`, and
     * the polarity-corrected query is UNSAT → suppress).
     *
     * <p>When the source type is SAME-WIDTH as the result
     * type (e.g. `int data; int result = data - 1`),
     * the BV32 wrap of `INT_MIN - 1 = INT_MAX` is NOT
     * `s< INT_MIN`, so the polarity-corrected query is
     * UNSAT for the BAD case (the finding is silently
     * suppressed). The polarity-corrected hypothesis is
     * only correct for the narrowing case. For the
     * same-width case, R437 (this method's
     * {@code checkSltSameWidth} sibling) uses
     * {@code mkBVSubNoUnderflow} which is the right
     * predicate.</p>
     *
     * <p>The `narrowingSource` parameter is `true` in the
     * 5-arg overload (preserves the R138 v2 / R403
     * REVERTED behavior — always fire, which is
     * equivalent to pre-R138 because the polarity
     * bug always returned SAT). Callers that know the
     * source-vs-target width relationship (e.g. the
     * CWE-191 {@code checkUnderflow} call site in
     * IntegerOverflowChecker) can pass `false` to
     * suppress the polarity-corrected query for the
     * same-width case (avoiding the false negative).</p>
     */
    public static String checkSlt(Object result, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth,
                                  boolean narrowingSource) {
        if (!Z3_AVAILABLE || result == null) return null;
        try {
            Object limBv = bitWidth == 64
                    ? invokeOnContext("mkBV", typeMin, 64)
                    : invokeOnContext("mkBV", (int) (typeMin & 0xFFFFFFFFL), 32);
            // R138 v2 (2026-08-08): REVERTED — see
            // docs/R403-CWE191-CHECKSLT-POLARITY-FINDINGS-2026-08-08.md
            // for the analysis. The pre-R138 code adds
            // `mkNot(mkBVSLT(result, typeMin))` to the
            // solver, which is `result s>= typeMin`. The
            // hypothesis is the NEGATION of the underflow
            // condition. In BV32 the assertion
            // `result s>= Integer.MIN_VALUE` is trivially
            // always true, so the Z3 path always returns
            // SAT and the caller always fires the
            // finding. R138 v1 sidestepped this with the
            // `enumBoundedArithOneSide` pre-check. R138 v2
            // attempted to fix the polarity (remove
            // `mkNot`) but the corrected hypothesis
            // `result s< typeMin` is only sound for
            // narrowing source types (char/short → int
            // promotion: BV32 wrap to -129 is correctly
            // s< -128). For same-width source types
            // (int source → int result), BV32 wrap of
            // INT_MIN-1 is INT_MAX which is NOT s< INT_MIN,
            // so the corrected hypothesis is UNSAT for the
            // BAD case `int data = fscanf(); int result =
            // data - 1;` and the finding is silently
            // suppressed. The R138 v2 polarity fix is
            // deferred until a per-source-type predicate
            // is added (e.g. `mkBVSubNoUnderflow(_, _, true)`
            // for the same-width case).
            // R409 (2026-08-08): apply the polarity fix
            // CONDITIONALLY. When `narrowingSource` is
            // true (the source type is narrower than the
            // BinaryOp result type), use the
            // polarity-corrected hypothesis `slt` (no
            // `mkNot`). When `narrowingSource` is false
            // (same-width source), use the original
            // `mkNot(slt)` hypothesis which is always-true
            // in BV32 and preserves the pre-R138 "always
            // fire" behavior for the same-width case
            // (where the polarity-corrected query would
            // incorrectly suppress the BAD case). The
            // 5-arg overload (above) defaults
            // `narrowingSource` to `true` to preserve
            // the pre-R409 behavior for callers that
            // don't know the width relationship.
            Object slt = invokeOnContext("mkBVSLT", result, limBv);
            Object overflow = narrowingSource ? slt
                    : invokeOnContext("mkNot", slt);
            Object s = invokeOnContext("mkSolver");
            if (s == null) return null;
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) { /* proceed without timeout */ }
            java.util.List<Object> all = new java.util.ArrayList<>();
            all.add(overflow);
            if (defConstraints != null) {
                for (Object c : defConstraints) if (c != null) all.add(c);
            }
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, all.size());
            for (int i = 0; i < all.size(); i++) {
                java.lang.reflect.Array.set(arr, i, all.get(i));
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = invoke(s, "check");
            if (status == enumValue("SATISFIABLE")) {
                Object m = invoke(s, "getModel");
                String modelStr = (m == null) ? "" : " model=" + modelToString(m);
                return modelSummary + modelStr;
            }
            return null;
        } catch (Exception e) { return null; }
    }

    /**
     * Add a batch of pre-built constraints (Z3 {@code BoolExpr}s) to a
     * solver in a single varargs {@code Solver.add(Expr...[])} call.
     * Returns the number of constraints actually added (nulls and
     * non-{@code BoolExpr} entries are silently skipped).
     *
     * <p>Used by the symbolic interpreter and the buffer-overflow
     * checker to assert every path condition plus the bug hypothesis
     * atomically. Each call uses the same single varargs add() shape
     * as the rest of the Z3 wrapper so reflective method resolution
     * stays consistent.</p>
     */
    public static int addAll(Object solver, java.util.List<Object> constraints) {
        if (solver == null || constraints == null || constraints.isEmpty()) return 0;
        try {
            ClassLoader z3Loader = solver.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            java.util.List<Object> live = new java.util.ArrayList<>();
            for (Object c : constraints) if (c != null) live.add(c);
            if (live.isEmpty()) return 0;
            Object arr = java.lang.reflect.Array.newInstance(exprCls, live.size());
            for (int i = 0; i < live.size(); i++) {
                java.lang.reflect.Array.set(arr, i, live.get(i));
            }
            solver.getClass().getMethod("add", arr.getClass()).invoke(solver, arr);
            return live.size();
        } catch (Throwable t) { return 0; }
    }

    /**
     * Make a fresh Z3 solver with the default timeout already applied.
     * Returns {@code null} when Z3 is unavailable. Equivalent to
     * {@code invokeContext("mkSolver")} followed by the timeout-setting
     * block from {@link #check}; factored out so callers that need a
     * solver (e.g. the symbolic interpreter's path-condition path) do
     * not re-implement the timeout dance.
     */
    public static Object freshSolver() {
        if (!Z3_AVAILABLE) return null;
        // R172e+1: budget check. When the cumulative query
        // count exceeds the configured budget, refuse to
        // open a new solver so callers fall through to the
        // no-finding path. The counter increments only on
        // success so a refused query doesn't permanently
        // block the budget. R181 also checks the per-thread
        // budget (more restrictive when set).
        if (!tryConsumeZ3Query()) {
            return null;
        }
        try {
            Object s = invokeOnContext("mkSolver");
            if (s == null) {
                // Roll back the consumption since we didn't
                // actually open a solver. R181: also roll
                // back the per-thread counter.
                z3QueryCount.decrementAndGet();
                z3QueryCountByThread.get().decrementAndGet();
                return null;
            }
            try {
                Object params = invokeOnContext("mkParams");
                if (params != null) {
                    invoke(params, "add", "timeout", (int) defaultTimeoutMillis());
                    invoke(s, "setParameters", params);
                }
            } catch (Throwable t) {
                // proceed without timeout
            }
            return s;
        } catch (Throwable t) {
            // R181: roll back both global and per-thread.
            z3QueryCount.decrementAndGet();
            z3QueryCountByThread.get().decrementAndGet();
            return null;
        }
    }

    /**
     * Extract a structured model: a map of {@code variable name -> BV32
     * decimal value}. Walks the Z3 model's constant declarations and
     * pulls the interpretation for each BV const. Returns an empty map
     * if the model or its declarations are missing.
     */
    private static Map<String, Long> extractModel(Object model) {
        Map<String, Long> out = new LinkedHashMap<>();
        if (model == null) return out;
        try {
            Object decls = invoke(model, "getDecls");
            if (decls == null) return out;
            // Z3 4.14 returns FuncDecl[] (a plain array), not an
            // Iterable. Iterate reflectively so we don't depend on
            // the array's component type.
            int len = Array.getLength(decls);
            for (int i = 0; i < len; i++) {
                Object decl = Array.get(decls, i);
                Object nameSym = invoke(decl, "getName");
                if (nameSym == null) continue;
                // Symbol.toString() is overridden in z3 to give
                // the printed name; treat it as a String.
                String s = String.valueOf(nameSym);
                Object interp = invoke(model, "getConstInterp", decl);
                if (interp == null) continue;
                try {
                    Long v = bvToLong(interp);
                    if (v != null) out.put(s, v);
                } catch (Throwable t) {
                    // ignore non-BV interpretations
                }
            }
        } catch (Throwable t) {
            // best-effort; caller treats empty as "no model"
        }
        return out;
    }

    /** Render the model as a compact string for findings/console output. */
    private static String modelToString(Object model) {
        Map<String, Long> m = extractModel(model);
        if (m.isEmpty()) return "<empty>";
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Long> e : m.entrySet()) {
            if (!first) sb.append(", ");
            sb.append(e.getKey()).append("=").append(e.getValue());
            first = false;
        }
        return sb.append("}").toString();
    }

    /**
     * Pull the long value from a Z3 BitVecNum. Z3 may also return
     * a BitVecExpr (symbolic) which we cannot reduce to a single
     * long — caller treats null as "no concrete value".
     */
    private static Long bvToLong(Object bv) {
        try {
            Object v = invoke(bv, "getLong");
            if (v instanceof Long l) return l;
            if (v instanceof Integer i) return i.longValue();
            return null;
        } catch (Throwable t) {
            return null;
        }
    }

    public static final class SolverResult {
        public enum Kind { SAT, UNSAT, UNKNOWN, UNAVAILABLE }
        public final Kind kind;
        public final Map<String, Long> model;
        private SolverResult(Kind k, Map<String, Long> m) { this.kind = k; this.model = m; }
        public static SolverResult sat(Map<String, Long> m) {
            return new SolverResult(Kind.SAT, m == null ? Map.of() : m);
        }
        public static SolverResult unsat()           { return new SolverResult(Kind.UNSAT, null); }
        public static SolverResult unknown()         { return new SolverResult(Kind.UNKNOWN, null); }
        public static SolverResult unavailable()     { return new SolverResult(Kind.UNAVAILABLE, null); }
        public boolean isSat()         { return kind == Kind.SAT; }
        public boolean isUnsat()       { return kind == Kind.UNSAT; }
        public boolean isUnknown()     { return kind == Kind.UNKNOWN; }
        public boolean isUnavailable() { return kind == Kind.UNAVAILABLE; }
    }

    private static final AtomicLong FRESH = new AtomicLong();
    public static String freshName(String prefix) { return prefix + "_" + FRESH.incrementAndGet(); }
    public static Map<String, Object> newVarCache() { return new HashMap<>(); }
    public static String labelOf(TacInstruction ins) {
        return "ins@" + Integer.toHexString(System.identityHashCode(ins));
    }
}
