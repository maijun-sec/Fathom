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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Smoke tests for the Z3 wrapper. When the Z3 native library
 * is unavailable the {@code z3Required_*} tests are skipped.
 *
 * <p>With the z3-turnkey dependency on the classpath (see
 * {@code <dependency>tools.aqua:z3-turnkey</dependency>} in
 * {@code fathom-dfa/pom.xml}), the Z3 path is actually exercised.
 * The {@code z3Required_*} tests below call the Z3 API directly
 * (bypassing {@link Z3Solver#check}'s reflective wrapper) to
 * confirm SAT/UNSAT verdicts are correct.</p>
 */
class Z3SolverTest {

    @Test
    void z3MayOrMayNotBeAvailable() {
        boolean a = Z3Solver.isAvailable();
        boolean b = Z3Solver.isAvailable();
        assertNotNull(Boolean.valueOf(a));
        assertNotNull(Boolean.valueOf(b));
    }

    // ──────────── R172e+1 Z3 query budget tests (2026-08-02) ────────

    /**
     * R172e+1: the counter starts at 0 after reset and
     * increments on each successful {@code freshSolver}.
     */
    @Test
    void queryCounterIncrementsOnFreshSolver() {
        Z3Solver.resetZ3QueryCount();
        Z3Solver.setZ3QueryBudget(Integer.MAX_VALUE);
        int before = Z3Solver.getZ3QueryCount();
        Z3Solver.withContext(() -> {
            Object s1 = Z3Solver.freshSolver();
            Object s2 = Z3Solver.freshSolver();
            // s1 / s2 may be null when Z3 isn't on the
            // classpath; we only check the counter
            // deltas, not the solver objects.
            int after = Z3Solver.getZ3QueryCount();
            int delta = after - before;
            // Each successful freshSolver increments by 1.
            // When Z3 is missing, freshSolver returns null
            // before touching the counter, so delta == 0.
            // When Z3 is present, delta == 2.
            if (Z3Solver.isAvailable()) {
                assertEquals(2, delta,
                        "two freshSolver calls should add 2 to the counter");
            } else {
                assertEquals(0, delta,
                        "missing Z3 should leave the counter unchanged");
            }
            return null;
        });
    }

    /**
     * R172e+1: when the budget is exceeded, freshSolver
     * returns null and the counter stops at the budget.
     */
    @Test
    void queryBudgetCausesFreshSolverToReturnNull() {
        Z3Solver.resetZ3QueryCount();
        Z3Solver.setZ3QueryBudget(2);
        Z3Solver.withContext(() -> {
            Object s1 = Z3Solver.freshSolver();
            Object s2 = Z3Solver.freshSolver();
            Object s3 = Z3Solver.freshSolver();
            if (Z3Solver.isAvailable()) {
                // The first two succeed; the third is
                // refused by the budget.
                assertNotNull(s1, "first freshSolver should succeed");
                assertNotNull(s2, "second freshSolver should succeed");
                assertEquals(null, s3,
                        "third freshSolver should be refused (budget=2)");
                assertEquals(2, Z3Solver.getZ3QueryCount(),
                        "counter should cap at the budget");
            } else {
                // Missing Z3: freshSolver returns null
                // BEFORE touching the counter, so all
                // three are null and the counter stays 0.
                assertEquals(null, s1);
                assertEquals(null, s2);
                assertEquals(null, s3);
                assertEquals(0, Z3Solver.getZ3QueryCount());
            }
            return null;
        });
        // Restore default budget for subsequent tests.
        Z3Solver.setZ3QueryBudget(Integer.MAX_VALUE);
    }

    /**
     * R172e+1: resetZ3QueryCount() clears the cumulative
     * counter so a new run starts at 0.
     */
    @Test
    void resetZ3QueryCountClearsCounter() {
        Z3Solver.setZ3QueryBudget(Integer.MAX_VALUE);
        Z3Solver.withContext(() -> {
            Z3Solver.freshSolver();
            Z3Solver.freshSolver();
            // Counter is now > 0 (when Z3 is available).
            int before = Z3Solver.getZ3QueryCount();
            assertTrue(before >= 0);
            Z3Solver.resetZ3QueryCount();
            assertEquals(0, Z3Solver.getZ3QueryCount(),
                    "resetZ3QueryCount() should clear the counter");
            return null;
        });
    }

    // ──────────── R181 per-(checker, fn) Z3 budget tests (2026-08-03) ─────

    /**
     * R181: per-thread budget is independent from the
     * global budget. Setting a per-thread budget limits
     * queries on the current thread, even when the global
     * budget is high.
     */
    @Test
    void perThreadBudgetIsMoreRestrictiveThanGlobal() {
        // Global high, per-thread low.
        Z3Solver.setZ3QueryBudget(Integer.MAX_VALUE);
        Z3Solver.setThreadZ3QueryBudget(2);
        Z3Solver.resetThreadZ3QueryCount();
        Z3Solver.withContext(() -> {
            Object s1 = Z3Solver.freshSolver();
            Object s2 = Z3Solver.freshSolver();
            Object s3 = Z3Solver.freshSolver();
            if (Z3Solver.isAvailable()) {
                // The first two should succeed; the third
                // refused by the per-thread budget.
                assertNotNull(s1, "first freshSolver should succeed");
                assertNotNull(s2, "second freshSolver should succeed");
                assertEquals(null, s3,
                        "third freshSolver should be refused (per-thread budget=2)");
                assertEquals(2, Z3Solver.getThreadZ3QueryCount(),
                        "per-thread counter should cap at 2");
            } else {
                // Missing Z3: all 3 return null before
                // touching the counter.
                assertEquals(null, s1);
                assertEquals(null, s2);
                assertEquals(null, s3);
                assertEquals(0, Z3Solver.getThreadZ3QueryCount());
            }
            return null;
        });
        // Restore defaults.
        Z3Solver.setThreadZ3QueryBudget(Integer.MAX_VALUE);
    }

    /**
     * R181: resetThreadZ3QueryCount() clears the
     * per-thread counter so a new dispatch starts fresh.
     */
    @Test
    void resetThreadZ3QueryCountClearsThreadCounter() {
        Z3Solver.setZ3QueryBudget(Integer.MAX_VALUE);
        Z3Solver.setThreadZ3QueryBudget(Integer.MAX_VALUE);
        Z3Solver.withContext(() -> {
            Z3Solver.freshSolver();
            Z3Solver.freshSolver();
            int before = Z3Solver.getThreadZ3QueryCount();
            assertTrue(before >= 0);
            Z3Solver.resetThreadZ3QueryCount();
            assertEquals(0, Z3Solver.getThreadZ3QueryCount(),
                    "resetThreadZ3QueryCount() should clear the per-thread counter");
            return null;
        });
    }

    /**
     * R181: setThreadZ3QueryBudget returns the previous
     * value, enabling save/restore around a dispatch.
     */
    @Test
    void setThreadZ3QueryBudgetReturnsPreviousValue() {
        // Save the current (default MAX_VALUE) and set a cap.
        int prev = Z3Solver.setThreadZ3QueryBudget(500);
        assertEquals(Integer.MAX_VALUE, prev,
                "default per-thread budget should be MAX_VALUE");
        assertEquals(500, Z3Solver.getThreadZ3QueryBudget());
        // Restore.
        int prev2 = Z3Solver.setThreadZ3QueryBudget(prev);
        assertEquals(500, prev2);
        assertEquals(Integer.MAX_VALUE, Z3Solver.getThreadZ3QueryBudget());
    }

    @Test
    void withContextRunsEvenWhenZ3Missing() {
        Integer r = Z3Solver.withContext((java.util.function.Supplier<Integer>) () -> 42);
        assertNotNull(r);
        assertTrue(r == 42);
    }

    @Test
    void checkReturnsUnavailWhenZ3Missing() {
        assumeTrue(!Z3Solver.isAvailable(), "only meaningful when Z3 is missing");
        Z3Solver.SolverResult r = Z3Solver.check();
        assertTrue(r.isUnavailable() || r.isUnknown());
    }

    @Test
    void z3Required_bv32ArithIsSat() {
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        String status = Z3Solver.withContext(() -> {
            try {
                Object x = Z3Solver.translateOperand(
                        new TacOperand.TacVar("x", 0, null, 0),
                        Z3Solver.newVarCache());
                Object ten = Z3Solver.translateOperand(
                        new TacOperand.TacConst(10, (TacType) null),
                        Z3Solver.newVarCache());
                Object one = Z3Solver.translateOperand(
                        new TacOperand.TacConst(1, (TacType) null),
                        Z3Solver.newVarCache());
                // mkBVAdd is declared on AbstractContext (super of
                // Context), so getMethod doesn't see it. Use
                // getMethods to find it.
                Object xPlus1 = invokeContextMethod("mkBVAdd",
                        new Class<?>[]{findClass("com.microsoft.z3.Expr"),
                                       findClass("com.microsoft.z3.Expr")},
                        x, one);
                Object eq = invokeContextMethod("mkEq",
                        new Class<?>[]{findClass("com.microsoft.z3.Expr"),
                                       findClass("com.microsoft.z3.Expr")},
                        xPlus1, ten);
                return checkStatus(new Object[]{eq});
            } catch (Throwable t) {
                throw new RuntimeException("probe failed: " + t, t);
            }
        });
        assertEquals("SATISFIABLE", status,
                "Z3 should report SAT for x + 1 == 10 (x=9)");
    }

    @Test
    void z3Required_bv32InconsistentIsUnsat() {
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        String status = Z3Solver.withContext(() -> {
            try {
                Object x = Z3Solver.translateOperand(
                        new TacOperand.TacVar("x", 0, null, 0),
                        Z3Solver.newVarCache());
                Object five = Z3Solver.translateOperand(
                        new TacOperand.TacConst(5, (TacType) null),
                        Z3Solver.newVarCache());
                Object seven = Z3Solver.translateOperand(
                        new TacOperand.TacConst(7, (TacType) null),
                        Z3Solver.newVarCache());
                ClassLoader z3Loader = currentCtx().getClass().getClassLoader();
                Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
                Object eq5 = invokeContextMethod("mkEq",
                        new Class<?>[]{exprCls, exprCls}, x, five);
                Object eq7 = invokeContextMethod("mkEq",
                        new Class<?>[]{exprCls, exprCls}, x, seven);
                System.err.println("[probe] eq5=" + eq5 + " eq7=" + eq7);
                return checkStatus(new Object[]{eq5, eq7});
            } catch (Throwable t) {
                throw new RuntimeException("probe failed: " + t, t);
            }
        });
        assertEquals("UNSATISFIABLE", status,
                "Z3 should report UNSAT for x==5 AND x==7");
    }

    private static String checkStatus(Object[] constraints) throws Exception {
        ClassLoader z3Loader = currentCtx().getClass().getClassLoader();
        Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
        Object solver = invokeContext("mkSolver");
        // Build the array in the z3 class loader so Class equality
        // succeeds inside getMethod().
        Object arr = java.lang.reflect.Array.newInstance(exprCls, constraints.length);
        for (int i = 0; i < constraints.length; i++) {
            java.lang.reflect.Array.set(arr, i, constraints[i]);
        }
        // List all methods named "Add" on the solver class
        // (declared + inherited) to debug class loader mismatches.
        java.lang.reflect.Method add = null;
        StringBuilder dump = new StringBuilder("solver class=").append(solver.getClass().getName())
                .append(" loader=").append(solver.getClass().getClassLoader())
                .append(" isInterface=").append(solver.getClass().isInterface())
                .append("\n");
        for (java.lang.reflect.Method m : solver.getClass().getMethods()) {
            String n = m.getName();
            String nAscii = "";
            for (int i = 0; i < n.length(); i++) nAscii += String.format("%02x ", (int) n.charAt(i));
            dump.append("  method: [").append(n).append("] ascii=").append(nAscii)
                    .append(" paramCount=").append(m.getParameterCount())
                    .append(" decl=").append(m.getDeclaringClass().getName()).append("\n");
        }
        for (java.lang.reflect.Method m : solver.getClass().getMethods()) {
            if (m.getName().equals("add") && m.getParameterCount() == 1) {
                add = m; break;
            }
        }
        if (add == null) throw new RuntimeException("Solver.add not found\n" + dump + "  -- inner: " + java.util.Arrays.toString(solver.getClass().getDeclaredMethods()));
        add.invoke(solver, arr);
        // Solver.check() (lowercase in z3 4.14) returns a Status
        // enum. We scan declared methods to find the right name.
        java.lang.reflect.Method check = null;
        for (java.lang.reflect.Method m : solver.getClass().getMethods()) {
            if (m.getName().equalsIgnoreCase("check")
                    && m.getParameterCount() == 0) {
                check = m; break;
            }
        }
        if (check == null) throw new RuntimeException("Solver.check not found");
        try {
            Object status = check.invoke(solver);
            return String.valueOf(status);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            throw new RuntimeException("z3 check failed: " + ite.getCause(), ite.getCause());
        }
    }

    private static Object invokeContext(String method, Object... args) {
        try {
            Class<?>[] pts = new Class<?>[args.length];
            for (int i = 0; i < args.length; i++) {
                Object a = args[i];
                if (a == null) pts[i] = Object.class;
                else if (a instanceof Integer) pts[i] = int.class;
                else if (a instanceof Long) pts[i] = long.class;
                else if (a instanceof Boolean) pts[i] = boolean.class;
                else pts[i] = a.getClass();
            }
            Object ctx = currentCtx();
            return ctx.getClass().getMethod(method, pts).invoke(ctx, args);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Look up a method on the current Z3 Context by scanning all
     * declared methods (which includes inherited ones). Z3 4.14
     * puts most methods on {@code AbstractContext} (the super of
     * {@code Context}), so {@code getMethod} on the concrete
     * {@code Context} class doesn't see them. Passing the explicit
     * parameter types is required because the {@code getMethods}
     * loop could otherwise pick an overload with the wrong number
     * of args.
     */
    private static Object invokeContextMethod(String method, Class<?>[] pts, Object... args) {
        try {
            Object ctx = currentCtx();
            java.lang.reflect.Method m = null;
            for (java.lang.reflect.Method cand : ctx.getClass().getMethods()) {
                if (!cand.getName().equalsIgnoreCase(method)) continue;
                if (cand.getParameterCount() != pts.length) continue;
                if (cand.isVarArgs() && pts.length >= 1) {
                    // The reflective getMethod signature for
                    // varargs accepts the array type, not the
                    // element type; bail out to single-arg below.
                    continue;
                }
                Class<?>[] cpts = cand.getParameterTypes();
                boolean match = true;
                StringBuilder matchLog = new StringBuilder();
                for (int i = 0; i < pts.length; i++) {
                    boolean eq = cpts[i].equals(pts[i]);
                    boolean asn = cpts[i].isAssignableFrom(pts[i]);
                    matchLog.append("  cpt[").append(i).append("]=").append(cpts[i].getName())
                            .append(" arg=").append(pts[i].getName())
                            .append(" eq=").append(eq).append(" asn=").append(asn).append("\n");
                    if (!asn) { match = false; break; }
                }
                if (!match) continue;
                m = cand; break;
            }
            if (m == null) {
                StringBuilder sb = new StringBuilder("no method " + method + " (looking for " + pts.length + " args");
                for (Class<?> p : pts) sb.append(" ").append(p.getName());
                sb.append(")\nCandidates named ").append(method).append(":\n");
                for (java.lang.reflect.Method cand : ctx.getClass().getMethods()) {
                    if (!cand.getName().equalsIgnoreCase(method)) continue;
                    sb.append("  ");
                    for (Class<?> p : cand.getParameterTypes()) sb.append(p.getName()).append(",");
                    sb.append(" -> ").append(cand.getReturnType().getName()).append("\n");
                }
                try {
                    java.nio.file.Files.write(java.nio.file.Paths.get("D:\\cache\\z3_methods.log"),
                            sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                } catch (Throwable t) { /* ignore */ }
                throw new RuntimeException(sb.toString());
            }
            return m.invoke(ctx, args);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            // Unwrap the target's exception so callers can see
            // what z3 actually threw.
            throw new RuntimeException("z3 " + method + " failed: "
                    + ite.getCause(), ite.getCause());
        } catch (Throwable t) {
            throw new RuntimeException("invoke " + method + " failed: " + t, t);
        }
    }

    private static Class<?> findClass(String name) {
        try {
            return Class.forName(name);
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    private static Object currentCtx() {
        try {
            java.lang.reflect.Field f = Z3Solver.class.getDeclaredField("CURRENT");
            f.setAccessible(true);
            ThreadLocal<?> tl = (ThreadLocal<?>) f.get(null);
            return tl.get();
        } catch (Throwable t) {
            return null;
        }
    }
}
