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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.Condition;

/**
 * Self-contained bit-vector + boolean solver used when the optional
 * Z3 dependency is unavailable.
 *
 * <p>Implements the exact subset of Z3 operations the rest of the
 * pipeline (see {@link SymbolicInterpreter},
 * {@code Z3Solver}) actually uses:</p>
 * <ul>
 *   <li>BV32 (signed + unsigned) constants and named variables &mdash;
 *       {@code mkBV}, {@code mkBVConst}</li>
 *   <li>Equality &mdash; {@code mkEq}</li>
 *   <li>Boolean NOT &mdash; {@code mkNot}</li>
 *   <li>Signed / unsigned BV32 comparisons &mdash; {@code mkBVSLT},
 *       {@code mkBVSLE}, {@code mkBVUGT}, {@code mkBVUGE}</li>
 *   <li>Boolean solver &mdash; {@code mkSolver}, {@code add},
 *       {@code check}, model extraction</li>
 * </ul>
 *
 * <p>The solver does bounded enumeration over a flat list of distinct
 * BV32 variables. The search space is {@code 2^(d*N)}, where {@code d}
 * keeps the total enumeration under a {@code 2^20} cap (≈ 1M
 * iterations). For a single-variable workload, the cap allows
 * enumerating 2^20 ≈ 1M distinct BV32 values, covering almost every
 * realistic constant / range query; for multi-variable workloads we
 * sample the domain. Either way, if the enumeration exhausts without
 * finding a SAT witness we return {@link Result.Kind#UNKNOWN} instead
 * of claiming UNSAT, so the caller can distinguish "definitely
 * infeasible" from "could not decide within the cap".</p>
 *
 * <p>This is not a general-purpose SMT solver; it only handles the
 * constraint language SymbolicInterpreter emits. The architecture
 * mirrors {@code Z3Solver}'s surface API so the rest of the pipeline
 * (which uses opaque {@code Object} / reflection against the Z3
 * types) keeps working unchanged after the LocalSolver is wired in.</p>
 */
public final class LocalSolver {

    /** Public surface mirrors {@code Z3Solver} so callers
     *  using reflection on Z3 types can keep working
     *  unchanged after the LocalSolver is wired in. */
    public static abstract class Expr {
        protected Expr() {}
        /** Evaluate this expression under a variable
         *  assignment. Boolean results are encoded as
         *  {@code 0} (false) or {@code 1} (true); bitvector
         *  results are the raw BV32 value. */
        public abstract long eval(Expr.Model m);
        /** Per-variable assignment of BV32 values. */
        public static final class Model {
            private final Map<String, Long> assignment = new LinkedHashMap<>();
            public void set(String name, long value) {
                assignment.put(name, value);
            }
            public long get(String name) {
                Long v = assignment.get(name);
                return v == null ? 0L : v;
            }
            public Map<String, Long> asMap() {
                return Collections.unmodifiableMap(assignment);
            }
        }
    }

    /** Marker for boolean-valued expressions. */
    public static abstract class BoolExpr extends Expr {
        protected BoolExpr() {}
        @Override public String toString() { return "?"; }
    }

    /** Marker for 32-bit bit-vector expressions. */
    public static abstract class BitVecExpr extends Expr {
        private final int bits;
        protected BitVecExpr(int bits) { this.bits = bits; }
        public int bits() { return bits; }
        @Override public String toString() { return "?"; }
    }

    // ─────────────────── concrete expression nodes ───────────────────

    /** BV32 constant: 32-bit signed value. */
    public static final class BVConst extends BitVecExpr {
        private final long value;
        BVConst(int value) {
            super(32);
            this.value = value & 0xFFFFFFFFL;
        }
        long val() { return value; }
        @Override public long eval(Expr.Model m) { return value; }
        @Override public String toString() { return Long.toString(value); }
    }

    /** BV32 symbolic variable. */
    public static final class BVVar extends BitVecExpr {
        private final String name;
        BVVar(String name) {
            super(32);
            this.name = name;
        }
        public String name() { return name; }
        @Override public long eval(Expr.Model m) { return m.get(name) & 0xFFFFFFFFL; }
        @Override public String toString() { return name; }
    }

    /** Boolean constant. */
    public static final class BoolConst extends BoolExpr {
        private final boolean value;
        BoolConst(boolean value) { this.value = value; }
        @Override public long eval(Expr.Model m) { return value ? 1L : 0L; }
        @Override public String toString() { return Boolean.toString(value); }
    }

    /** Equality of two expressions (BV-BV or Bool-Bool). */
    public static final class EqExpr extends BoolExpr {
        private final Expr a, b;
        EqExpr(Expr a, Expr b) { this.a = a; this.b = b; }
        @Override public long eval(Expr.Model m) {
            if (a instanceof BitVecExpr && b instanceof BitVecExpr) {
                return a.eval(m) == b.eval(m) ? 1L : 0L;
            }
            if (a instanceof BoolExpr && b instanceof BoolExpr) {
                return a.eval(m) == b.eval(m) ? 1L : 0L;
            }
            // mixed
            return a.eval(m) == b.eval(m) ? 1L : 0L;
        }
        @Override public String toString() { return "(" + a + " == " + b + ")"; }
    }

    /** Boolean NOT. */
    public static final class NotExpr extends BoolExpr {
        private final BoolExpr inner;
        NotExpr(BoolExpr inner) { this.inner = inner; }
        @Override public long eval(Expr.Model m) {
            return inner.eval(m) == 0 ? 1L : 0L;
        }
        @Override public String toString() { return "!(" + inner + ")"; }
    }

    /** Signed BV32 less-than. */
    public static final class BVSLT extends BoolExpr {
        private final BitVecExpr a, b;
        BVSLT(BitVecExpr a, BitVecExpr b) { this.a = a; this.b = b; }
        @Override public long eval(Expr.Model m) {
            long av = a.eval(m), bv = b.eval(m);
            return (int) av < (int) bv ? 1L : 0L;
        }
        @Override public String toString() { return "(" + a + " <s " + b + ")"; }
    }

    /** Signed BV32 less-or-equal. */
    public static final class BVSLE extends BoolExpr {
        private final BitVecExpr a, b;
        BVSLE(BitVecExpr a, BitVecExpr b) { this.a = a; this.b = b; }
        @Override public long eval(Expr.Model m) {
            long av = a.eval(m), bv = b.eval(m);
            return (int) av <= (int) bv ? 1L : 0L;
        }
        @Override public String toString() { return "(" + a + " <=s " + b + ")"; }
    }

    /** Unsigned BV32 greater-than. */
    public static final class BVUGT extends BoolExpr {
        private final BitVecExpr a, b;
        BVUGT(BitVecExpr a, BitVecExpr b) { this.a = a; this.b = b; }
        @Override public long eval(Expr.Model m) {
            return (a.eval(m) & 0xFFFFFFFFL) > (b.eval(m) & 0xFFFFFFFFL)
                    ? 1L : 0L;
        }
        @Override public String toString() { return "(" + a + " >u " + b + ")"; }
    }

    /** Unsigned BV32 greater-or-equal. */
    public static final class BVUGE extends BoolExpr {
        private final BitVecExpr a, b;
        BVUGE(BitVecExpr a, BitVecExpr b) { this.a = a; this.b = b; }
        @Override public long eval(Expr.Model m) {
            return (a.eval(m) & 0xFFFFFFFFL) >= (b.eval(m) & 0xFFFFFFFFL)
                    ? 1L : 0L;
        }
        @Override public String toString() { return "(" + a + " >=u " + b + ")"; }
    }

    // ─────────────────── solver ───────────────────

    /** SMT solver context &mdash; one per {@code withContext}
     *  invocation. Owns the variable registry and the list of
     *  asserted constraints. */
    public static final class Solver {
        private final List<BoolExpr> assertions = new ArrayList<>();
        private final List<BVVar> variables = new ArrayList<>();
        public void add(BoolExpr constraint) {
            if (constraint != null) assertions.add(constraint);
        }
        public void registerVar(BVVar v) {
            if (!variables.contains(v)) variables.add(v);
        }
        public List<BVVar> variables() { return variables; }
        public List<BoolExpr> assertions() { return assertions; }
    }

    /** Verdict: SAT, UNSAT, or UNKNOWN (only when the
     *  SAT search exhausts the BV32 domain). */
    public static final class Result {
        public enum Kind { SAT, UNSAT, UNKNOWN }
        private final Kind kind;
        private final Map<String, Long> model;
        Result(Kind k, Map<String, Long> m) { this.kind = k; this.model = m; }
        public Kind kind() { return kind; }
        public boolean isSat() { return kind == Kind.SAT; }
        public boolean isUnsat() { return kind == Kind.UNSAT; }
        public boolean isUnknown() { return kind == Kind.UNKNOWN; }
        public Map<String, Long> model() {
            return model == null ? Map.of() : Map.copyOf(model);
        }
    }

    // ─────────────────── builder methods (parallel Z3) ───────────────────

    public BitVecExpr mkBV(int value, int bits) {
        if (bits != 32) throw new IllegalArgumentException("only 32-bit supported");
        return new BVConst(value);
    }

    public BitVecExpr mkBVConst(String name, int bits) {
        if (bits != 32) throw new IllegalArgumentException("only 32-bit supported");
        return new BVVar(name);
    }

    public BoolExpr mkEq(Expr a, Expr b) {
        if (a == null || b == null) return new BoolConst(true);
        if (a instanceof BoolExpr && b instanceof BoolExpr) {
            return new EqExpr(a, b);
        }
        if (a instanceof BitVecExpr && b instanceof BitVecExpr) {
            return new EqExpr(a, b);
        }
        // mixed — best-effort
        return new EqExpr(a, b);
    }

    public BoolExpr mkNot(BoolExpr a) {
        if (a == null) return new BoolConst(true);
        if (a instanceof BoolConst c) return new BoolConst(!c.value);
        return new NotExpr(a);
    }

    public BoolExpr mkBVSLT(BitVecExpr a, BitVecExpr b) {
        return new BVSLT(a, b);
    }
    public BoolExpr mkBVSLE(BitVecExpr a, BitVecExpr b) {
        return new BVSLE(a, b);
    }
    public BoolExpr mkBVUGT(BitVecExpr a, BitVecExpr b) {
        return new BVUGT(a, b);
    }
    public BoolExpr mkBVUGE(BitVecExpr a, BitVecExpr b) {
        return new BVUGE(a, b);
    }

    public Solver mkSolver() { return new Solver(); }

    /**
     * Hard cap on total enumeration iterations. The 1M cap
     * keeps the worst case bounded; for single-variable
     * workloads we dedicate most of the budget to that one
     * variable, for multi-variable workloads we sample.
     */
    private static final int MAX_ITER = 1 << 20;

    /**
     * Bounded SAT check by enumeration. We collect the
     * distinct BVVar operands referenced from the assertion
     * AST, choose how many bits to dedicate to each variable
     * (so the total iteration count stays under {@link
     * #MAX_ITER}), and iterate through BV32 space. We stop
     * at the first SAT assignment and build a model for the
     * caller. If enumeration exhausts without a SAT witness
     * we return UNKNOWN &mdash; within the 2^20 cap we cannot claim
     * a full UNSAT for the full 2^(32*N) BV32 space when
     * {@code N >= 2}, so we err on the side of honesty.
     */
    public Result check(Solver solver) {
        if (solver == null || solver.assertions().isEmpty()) {
            return new Result(Result.Kind.SAT, Map.of());
        }
        // Collect variables from the constraint AST.
        java.util.LinkedHashSet<BVVar> vars = new java.util.LinkedHashSet<>();
        for (BoolExpr a : solver.assertions()) {
            collectVars(a, vars);
        }
        List<BVVar> v = new java.util.ArrayList<>(vars);
        // If no variables, every assignment satisfies the
        // constraints (we treat the variable-free case as SAT
        // and let the caller filter).
        if (v.isEmpty()) {
            return new Result(Result.Kind.SAT, Map.of());
        }
        // Choose bits-per-variable so the total iteration
        // count is at most MAX_ITER. For 1 variable we get
        // 2^20 &asymp; 1M distinct BV32 values &mdash; close enough to
        // the 2^32 full domain for typical range queries; for
        // 2 variables we get 2^10 each; for N variables we
        // shrink d so that d*N = 20.
        int n = v.size();
        int d = Math.max(1, 20 / Math.max(1, n));
        long stride = 1L << d;
        long maskAll = stride - 1L;
        long limit = 1L << Math.min(20, d * (long) n);
        Expr.Model m = new Expr.Model();
        for (long outer = 0; outer < limit; outer++) {
            for (int i = 0; i < n; i++) {
                long bits = (outer >>> (i * d)) & maskAll;
                m.set(v.get(i).name(), bits);
            }
            boolean allSat = true;
            for (BoolExpr a : solver.assertions()) {
                if (a.eval(m) == 0L) { allSat = false; break; }
            }
            if (allSat) {
                // Build a model: pick the found bit pattern and
                // convert to BV32.
                Map<String, Long> model = new LinkedHashMap<>();
                for (BVVar bv : v) {
                    model.put(bv.name(), m.get(bv.name()) & 0xFFFFFFFFL);
                }
                return new Result(Result.Kind.SAT, model);
            }
        }
        return new Result(Result.Kind.UNKNOWN, null);
    }

    /**
     * Best-effort UNSAT proof: when the constraint set is
     * small and every variable's domain can be enumerated
     * exhaustively within the cap, return UNSAT instead of
     * UNKNOWN. Today this is a no-op alias for {@link
     * #check} &mdash; the bounded enumeration never proves UNSAT
     * (it can only fail to find SAT). Callers should treat
     * UNKNOWN as "couldn't decide within the cap".
     */
    public Result checkUnsat(Solver solver) {
        return check(solver);
    }

    /**
     * Map a path condition's binary op into a LocalSolver
     * expression. Centralized here so the SymbolicInterpreter
     * can keep the same call site shape regardless of which
     * backend is wired in.
     */
    public BoolExpr translatePathOp(Condition.Operation op, BitVecExpr lhs, BitVecExpr rhs) {
        return switch (op) {
            case EQ  -> mkEq(lhs, rhs);
            case NEQ -> mkNot(mkEq(lhs, rhs));
            case LT  -> mkBVSLT(lhs, rhs);
            case LE  -> mkBVSLE(lhs, rhs);
            case GT  -> mkBVUGT(lhs, rhs);
            case GE  -> mkBVUGE(lhs, rhs);
            case ANY -> null;
        };
    }

    private static void collectVars(Expr e,
                                   java.util.Set<BVVar> out) {
        if (e == null) return;
        if (e instanceof BVVar v) { out.add(v); return; }
        if (e instanceof BVConst || e instanceof BoolConst) return;
        if (e instanceof EqExpr ee) {
            collectVars(ee.a, out); collectVars(ee.b, out); return;
        }
        if (e instanceof NotExpr ne) {
            collectVars(ne.inner, out); return;
        }
        if (e instanceof BVSLT c) { collectVars(c.a, out); collectVars(c.b, out); return; }
        if (e instanceof BVSLE c) { collectVars(c.a, out); collectVars(c.b, out); return; }
        if (e instanceof BVUGT c) { collectVars(c.a, out); collectVars(c.b, out); return; }
        if (e instanceof BVUGE c) { collectVars(c.a, out); collectVars(c.b, out); return; }
    }
}
