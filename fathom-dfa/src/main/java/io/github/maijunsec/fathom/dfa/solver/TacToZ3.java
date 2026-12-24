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
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Best-effort translator from TAC IR to Z3 expressions.
 *
 * <p>v1 only supports integer arithmetic. When the translator
 * encounters an expression shape it doesn't understand, it returns
 * {@code null}; callers treat null as "skip this path".</p>
 *
 * <p>This class is a thin adapter over the {@link Z3Solver}
 * translator. It does <b>not</b> call into Z3 directly &mdash; every
 * Z3 interaction goes through {@code Z3Solver}'s public API, so
 * the boundary stays clean and the engine can fall back gracefully
 * when Z3 isn't available.</p>
 *
 * <h2>R6.1: solver precision improvements</h2>
 *
 * <p>The original version was effectively a thin proxy over
 * {@link Z3Solver#translateOperand} (for variable / constant
 * operands), and the {@link TacInstruction.BinaryOp} body was
 * silently broken: it looked up Z3 methods using
 * {@code Object.class, Object.class} as the parameter types, but
 * Z3's typed overloads
 * ({@code mkBVAdd(BitVecExpr, BitVecExpr)},
 * {@code mkBVUGT(BitVecExpr, BitVecExpr)}, ...) are declared
 * against the {@code BitVecExpr} / {@code BoolExpr} interfaces.
 * {@code Class.getMethod(Object.class, Object.class)} therefore
 * threw {@code NoSuchMethodException} for every BinaryOp, which
 * the {@code try/catch} swallowed. Net effect: the engine could
 * translate leaf variables and constants, but every compound
 * expression on a symbolic path returned {@code null} and the
 * solver fell back to "unknown" &mdash; the analyzer couldn't
 * confirm or refute any non-trivial overflow / OOB pattern.</p>
 *
 * <p>R6.1 fixes this by routing every {@code mkBV*} / {@code mk*}
 * call through {@link Z3Solver#invokeContext}, which resolves
 * parameter types in the Z3 class loader. With the right
 * parameter types, three long-standing gaps were also closed:</p>
 *
 * <ol>
 *   <li><b>Logical operators</b> &mdash; C {@code &&} and {@code ||} lower
 *       to {@code BinaryOp(LOGICAL_AND/LOGICAL_OR, ...)}. Without
 *       them, an {@code if (p != NULL && p->x == 5)} short-circuit
 *       collapses to bare LHS, and the inner equality disappears
 *       from the Z3 formula. R6.1 wires them to {@code mkAnd} /
 *       {@code mkOr}, with short-circuit-friendly semantics for
 *       constant operands.</li>
 *   <li><b>{@code UnaryOp}</b> &mdash; {@code !x} and {@code ~x} are
 *       common in C conditions; the previous translator dropped
 *       them silently. R6.1 emits {@code mkNot} for
 *       {@code LogicalNot} and {@code mkBVNot} for
 *       {@code BitwiseNot}.</li>
 *   <li><b>{@code NE} normalization</b> &mdash; the previous code mapped
 *       {@code !=} to Z3's {@code mkDistinct}, which means
 *       "not equal and both sides are defined". For the bitvector
 *       ordering we use, {@code distinct} differs from
 *       {@code !eq} in some edge cases (NaN-style reasoning
 *       doesn't apply, but {@code distinct} is also used for
 *       tuples, where it has richer semantics than the C
 *       {@code !=} operator we're modelling). R6.1 normalizes
 *       {@code NE} to {@code mkNot(mkEq(a, b))} so the C
 *       semantics match exactly.</li>
 * </ol>
 *
 * <h2>R6.1: constant folding</h2>
 *
 * <p>KLEE has a dedicated {@code ConstantFoldingBuilder} that
 * folds simple patterns at construction time &mdash; {@code 0 + X = X},
 * {@code X - X = 0}, {@code X * 1 = X}, {@code X == X = true},
 * {@code X & 0 = 0}, etc. Without folding, the formula handed to
 * Z3 is larger than necessary, and more importantly, simple
 * constant propagation in the IR
 * ({@code i = 0; for (...) arr[i]}) can't be simplified before
 * the OOB query &mdash; meaning we ask Z3 about trivially safe
 * accesses for no reason.</p>
 *
 * <p>R6.1 implements a small folding layer in {@link #fold} (covering
 * the Juliet CWE-121/122/124/126/127 family patterns). Folding runs
 * before the Z3 call; the result is a Z3 constant expression (folded)
 * or the original translation (when no fold applies).</p>
 */
public final class TacToZ3 {

    private TacToZ3() {}

    /** Translate a single operand to a Z3 BV32 expression.
     *  Returns null for unknown shapes. */
    public static Object operand(TacOperand op, Map<String, Object> varCache) {
        return Z3Solver.translateOperand(op, varCache);
    }

    /**
     * R109: bit-width-aware operand translation. The pre-R109
     * hard-coded BV32 which silently truncated 64-bit values
     * (e.g. {@code mkBV(LLONG_MIN, 32) = 0}). For 8-byte C
     * types (LONG / ULONG / LONGLONG / ULONGLONG) the
     * caller should pass 64 so the Z3 query is sound.
     */
    public static Object operand(TacOperand op,
                                  Map<String, Object> varCache,
                                  int bitWidth) {
        return Z3Solver.translateOperand(op, varCache, bitWidth);
    }

    /**
     * Translate a single instruction's "value" (for Assign /
     * BinaryOp the produced value, for Branch the condition,
     * for Return the return value). Returns null for
     * non-applicable shapes.
     *
     * <p>R6.1: BinaryOp now uses {@link Z3Solver#invokeContext}
     * (which resolves method parameter types in the Z3 class
     * loader) so the typed {@code mkBVAdd(BitVecExpr,
     * BitVecExpr)} overloads are picked up. Logical and
     * arithmetic ops are routed to the right Z3 method;
     * constant operands are folded where possible; {@code NE}
     * is normalized to {@code Not(Eq)}.</p>
     */
    public static Object instruction(TacInstruction ins,
                                      Map<String, Object> varCache) {
        return instruction(ins, varCache, 32);
    }

    /**
     * R109: bit-width-aware instruction translation.
     * Pass {@code bitWidth=64} for 8-byte types so the
     * {@code Assign} / {@code BinaryOp} / {@code UnaryOp}
     * chain produces BV64 Z3 expressions consistent with
     * the sink's bit width. Pre-R109 the hard-coded BV32
     * truncated every 64-bit value to 32 bits and the
     * CWE-191 8-byte underflow query returned UNSAT.
     */
    public static Object instruction(TacInstruction ins,
                                      Map<String, Object> varCache,
                                      int bitWidth) {
        if (ins instanceof TacInstruction.Assign a) {
            return fold(a.source(), varCache, bitWidth);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return translateBinaryOp(b, varCache, bitWidth);
        }
        if (ins instanceof TacInstruction.UnaryOp u) {
            return translateUnaryOp(u, varCache, bitWidth);
        }
        if (ins instanceof TacInstruction.Return r) {
            return fold(r.value(), varCache, bitWidth);
        }
        if (ins instanceof TacInstruction.Branch br) {
            return fold(br.condition(), varCache, bitWidth);
        }
        if (ins instanceof TacInstruction.Phi p) {
            return translatePhi(p, varCache, bitWidth);
        }
        return null;
    }

    /**
     * Translate a {@link TacInstruction.BinaryOp} into a Z3
     * bit-vector / boolean expression. Handles arithmetic,
     * bitwise, comparison, and logical operators. Constant
     * operands are folded where possible (e.g. {@code 0 + x}
     * becomes {@code x} before the Z3 call); {@code NE} is
     * normalized to {@code Not(Eq)}.
     */
    private static Object translateBinaryOp(TacInstruction.BinaryOp b,
                                            Map<String, Object> varCache) {
        return translateBinaryOp(b, varCache, 32);
    }

    /**
     * R109: bit-width-aware BinaryOp translation. Pass
     * {@code bitWidth=64} for 8-byte types so the BV64
     * {@code mkBVAdd} / {@code mkBVSub} / etc. are used.
     */
    private static Object translateBinaryOp(TacInstruction.BinaryOp b,
                                            Map<String, Object> varCache,
                                            int bitWidth) {
        Object l = fold(b.left(), varCache, bitWidth);
        Object r = fold(b.right(), varCache, bitWidth);
        if (l == null || r == null) return null;

        // Special-case the comparison + logical ops that return
        // BoolExpr and are easier to fold at this layer than via
        // the general mk-method dispatch.
        switch (b.op()) {
            case EQ:  return mkNotNull(Z3Solver.invokeContext("mkEq", l, r));
            case NE: {
                Object eq = Z3Solver.invokeContext("mkEq", l, r);
                return eq == null ? null : Z3Solver.invokeContext("mkNot", eq);
            }
            case LT:  return mkNotNull(Z3Solver.invokeContext("mkBVSLT", l, r));
            case LE:  return mkNotNull(Z3Solver.invokeContext("mkBVSLE", l, r));
            case GT:  return mkNotNull(Z3Solver.invokeContext("mkBVSGT", l, r));
            case GE:  return mkNotNull(Z3Solver.invokeContext("mkBVSGE", l, r));
            case LOGICAL_AND: {
                // mkAnd(mkAnd(a, b), c) when one side is true /
                // false short-circuits to the other side.
                if (isZ3False(l)) return l;          // false && x  = false
                if (isZ3False(r)) return r;          // x && false  = false
                if (isZ3True(l))  return r;          // true && x   = x
                if (isZ3True(r))  return l;          // x && true   = x
                // mkAnd is varargs at the JVM level
                // (mkAnd(Expr<BoolSort>...)); we have to pass
                // an Expr[] array, not two separate args.
                return mkNotNull(Z3Solver.invokeVarargsContext("mkAnd",
                        java.util.List.of(l, r)));
            }
            case LOGICAL_OR: {
                if (isZ3True(l))  return l;          // true || x  = true
                if (isZ3True(r))  return r;          // x || true  = true
                if (isZ3False(l)) return r;          // false || x = x
                if (isZ3False(r)) return l;          // x || false = x
                return mkNotNull(Z3Solver.invokeVarargsContext("mkOr",
                        java.util.List.of(l, r)));
            }
            default: /* fall through to BV ops */
        }

        String opName = switch (b.op()) {
            case PLUS    -> "mkBVAdd";
            case MINUS   -> "mkBVSub";
            case MULT    -> "mkBVMul";
            case DIV     -> "mkBVSDiv";
            case MOD     -> "mkBVSMod";
            case BITAND  -> "mkBVAND";
            case BITOR   -> "mkBVOR";
            case BITXOR  -> "mkBVXOR";
            // R192: Z3 4.14 uses ALL-CAPS for shift ops
            // (mkBVSHL / mkBVASHR), not the camelCase we had
            // been passing (mkBVShl / mkBVAshr). The
            // pre-R192 method names were silently throwing
            // "Z3 context call failed" at every SHR / SHL
            // site, which Z3Solver treated as UNKNOWN and
            // dropped the corresponding out-of-bounds /
            // integer-overflow finding. Switching to the
            // correct Z3 method names restores those findings.
            case SHL     -> "mkBVSHL";
            case SHR     -> "mkBVASHR";
            default      -> null;
        };
        if (opName == null) return null;
        // Constant folding on the BV side. Catches the
        // 0 + x = x, x * 1 = x, x & 0 = 0, x ^ 0 = x,
        // x << 0 = x, x >> 0 = x patterns that show up in
        // Juliet CWE-190/191 chain code (`result = (data + 1) *
            // 1;` style). Folding returns either a fresh BV
            // constant or the surviving operand. We do this here
            // rather than in the solver because the *target* of
            // the BinaryOp may be referenced elsewhere (e.g. as
            // the array index) and the solver would otherwise see
            // a non-canonical shape that Z3 still has to
            // simplify internally.
            Long lc = bvConstValue(l);
            Long rc = bvConstValue(r);
        if (lc != null && rc != null) {
            // Both operands are concrete integers &mdash; fold to a
            // Z3 constant in BV32. The arithmetic respects the
            // bitvector wrap-around semantics (we apply & 0xFFFFFFFF
            // after every op) so the result is the exact value Z3
            // would compute, which is what we want for the
            // symbolic interpreter's counter-example model.
            return foldConstBinary(b.op(), lc, rc);
        }
        if (lc != null) {
            Object folded = foldConstantOnLeft(b.op(), lc, r);
            if (folded != null) return folded;
        }
        if (rc != null) {
            Object folded = foldConstantOnRight(b.op(), l, rc);
            if (folded != null) return folded;
        }
        return mkNotNull(Z3Solver.invokeContext(opName, l, r));
    }

    /**
     * Translate a {@link TacInstruction.UnaryOp} into a Z3
     * expression. Currently supports {@code LogicalNot}
     * (Z3 {@code mkNot}) and {@code BitwiseNot}
     * (Z3 {@code mkBVNot}); other unary ops (sizeof, alignof,
     * increment, deref) have no Z3 counterpart and return null.
     */
    private static Object translateUnaryOp(TacInstruction.UnaryOp u,
                                           Map<String, Object> varCache) {
        return translateUnaryOp(u, varCache, 32);
    }

    /**
     * R109: bit-width-aware UnaryOp translation. Pass
     * {@code bitWidth=64} for 8-byte types so the BV64
     * {@code mkBVNeg} is used.
     */
    private static Object translateUnaryOp(TacInstruction.UnaryOp u,
                                           Map<String, Object> varCache,
                                           int bitWidth) {
        Object e = fold(u.operand(), varCache, bitWidth);
        if (e == null) return null;
        return switch (u.op()) {
            case NOT    -> mkNotNull(Z3Solver.invokeContext("mkNot", e));
            case BITNOT -> mkNotNull(Z3Solver.invokeContext("mkBVNot", e));
            // R61: translate the unary minus (`-x`) into the
            // Z3 BV subtraction `0 - x`. The previous code
            // fell through to `null`, which silently dropped
            // the def-chain constraint `unop_0 = -2` and let
            // Z3 pick any value that would underflow in the
            // CWE-191 underflow query.
            case MINUS  -> {
                Object zero = Z3Solver.invokeContext("mkBV", 0, 32);
                if (zero == null) yield null;
                yield mkNotNull(Z3Solver.invokeContext("mkBVSub", zero, e));
            }
            case PLUS   -> e;
            default     -> null;
        };
    }

    /**
     * R269: translate a merge {@link TacInstruction.Phi} into a Z3
     * expression.
     *
     * <p>A Phi carries the value one of its incoming edges
     * delivers, so the merged variable ranges over the incoming
     * values - it is not an arbitrary value. Before R269 the
     * translator returned null for a Phi, so every caller dropped
     * the definition constraint of a merged variable: the variable
     * stayed a free bit-vector in the formula and Z3 was free to
     * pick any value for it. That is what turned a correct
     * {@code data = -2; result = data * 2} into an underflow
     * finding once the TAC started emitting the merge Phi that the
     * merge block really has.</p>
     *
     * <p>The encoding is the standard one: a fresh boolean selector
     * per incoming edge and a chain of {@code mkITE} terms, so the
     * merged value is one of the incoming values. The selectors are
     * unconstrained on purpose - which edge was taken is decided by
     * the path, not by the value, and the path conditions live
     * elsewhere in the formula.</p>
     */
    private static Object translatePhi(TacInstruction.Phi p,
                                       Map<String, Object> varCache,
                                       int bitWidth) {
        return phiValue(p, p.incoming(), varCache, bitWidth);
    }

    /**
     * R269: the value of a merge {@link TacInstruction.Phi}, given the
     * incoming edges that can actually be taken.
     *
     * <p>The encoding is the same as the all-incoming one (a fresh
     * boolean selector per edge and a chain of {@code mkITE} terms), but
     * the candidate set is narrowed to the live edges. An edge whose
     * source block is statically unreachable &mdash; because the TAC
     * materialised a constant branch condition &mdash; delivers no
     * value, so offering it to Z3 would let the solver pick a value the
     * program can never produce. That turns an UNSAT query into a SAT
     * one, which is a false positive.</p>
     *
     * <p>With a single live edge the merged variable is exactly that
     * edge's value, and the {@code mkITE} chain degenerates to it.</p>
     */
    public static Object phiValue(TacInstruction.Phi p,
                                  java.util.List<TacInstruction.Phi.Incoming> incoming,
                                  Map<String, Object> varCache,
                                  int bitWidth) {
        TacOperand tgt = p.target();
        if (!(tgt instanceof TacOperand.TacVar tv)) return null;
        if (incoming == null || incoming.isEmpty()) return null;
        StringBuilder keyBuilder = new StringBuilder("phi:")
                .append(tv.name()).append('_').append(tv.version());
        for (TacInstruction.Phi.Incoming inc : incoming) {
            keyBuilder.append('|').append(inc.predecessorLabel());
        }
        String key = keyBuilder.toString();
        Object cached = varCache.get(key);
        if (cached != null) return cached;
        java.util.List<Object> values = new java.util.ArrayList<>();
        for (TacInstruction.Phi.Incoming inc : incoming) {
            Object v = fold(inc.source(), varCache, bitWidth);
            if (v == null) return null;
            values.add(v);
        }
        Object result = values.get(values.size() - 1);
        for (int i = values.size() - 2; i >= 0; i--) {
            try {
                Object sel = freshBoolSelector(varCache, key + ":" + i);
                if (sel == null) return null;
                Object ite = Z3Solver.invokeContext("mkITE",
                        sel, values.get(i), result);
                if (ite == null) return null;
                result = ite;
            } catch (RuntimeException e) {
                // The Z3 call failed (unsupported shape, sort
                // mismatch). Fall back to "no constraint", which
                // is what the pre-R269 translator did for a Phi.
                return null;
            }
        }
        varCache.put(key, result);
        return result;
    }

    /**
     * R269: a fresh boolean selector for one incoming edge of a
     * merge Phi. Cached in the var cache so the same Phi yields the
     * same selector within one query.
     */
    private static Object freshBoolSelector(Map<String, Object> varCache,
                                            String key) {
        Object cached = varCache.get(key);
        if (cached != null) return cached;
        Object sel = Z3Solver.invokeContext("mkBoolConst",
                Z3Solver.freshName("phi_sel"));
        if (sel == null) return null;
        varCache.put(key, sel);
        return sel;
    }

    /**
     * Run a small constant-folding pass over a TAC operand
     * before translating it to Z3. For {@link TacOperand.TacConst}
     * the fold is a no-op (the constant is its own canonical
     * form); for {@link TacOperand.TacVar} we just call
     * {@link Z3Solver#translateOperand}. The fold is structured
     * this way so a future visitor that does a constant
     * assignment / SSA-walk fold layer can plug in here without
     * touching the call sites.
     */
    private static Object fold(TacOperand op, Map<String, Object> varCache) {
        return fold(op, varCache, 32);
    }

    /**
     * R109: bit-width-aware fold helper. The pre-R109
     * default used BV32 for every operand / const / binary
     * result. The 64-bit variant forwards to
     * {@link #operand(TacOperand, Map, int)} so the CWE-191
     * 8-byte type underflow query can model 64-bit
     * constants like LLONG_MIN without truncation.
     */
    private static Object fold(TacOperand op, Map<String, Object> varCache, int bitWidth) {
        return operand(op, varCache, bitWidth);
    }

    // ─────────────────── folding helpers ───────────────────

    /**
     * If {@code e} is a Z3 boolean constant, return its value;
     * otherwise null. Used by the short-circuit folds in
     * {@code LOGICAL_AND} / {@code LOGICAL_OR}.
     */
    /**
     * R197: Z3 4.14's {@code Expr.getBoolValue()} returns a
     * {@code Z3_lbool} enum (Z3_L_TRUE / Z3_L_FALSE / Z3_L_UNDEF),
     * not a Java {@code Boolean}. The pre-R197 code did
     * {@code if (v instanceof Boolean b) return b;} which always
     * failed &mdash; the short-circuit fold in
     * {@link #translateBinaryOp} {@code LOGICAL_AND} /
     * {@code LOGICAL_OR} was silently dead code. R197 switches to
     * enum-name comparison so the short-circuit actually fires
     * (this is a perf win on tautological / contradictory logical
     * expressions, not a correctness fix &mdash; Z3 still
     * simplifies correctly even when we don't fold).
     */
    private static boolean isZ3True(Object e) {
        if (e == null) return false;
        String n = e.getClass().getName();
        if (!n.startsWith("com.microsoft.z3.")) return false;
        try {
            Object v = e.getClass().getMethod("getBoolValue").invoke(e);
            // Z3_lbool enum constant Z3_L_TRUE (name = "Z3_L_TRUE").
            if (v != null && "Z3_L_TRUE".equals(v.toString())) return true;
        } catch (Throwable t) { /* not a bool expression */ }
        return false;
    }

    private static boolean isZ3False(Object e) {
        if (e == null) return false;
        String n = e.getClass().getName();
        if (!n.startsWith("com.microsoft.z3.")) return false;
        try {
            Object v = e.getClass().getMethod("getBoolValue").invoke(e);
            if (v != null && "Z3_L_FALSE".equals(v.toString())) return true;
        } catch (Throwable t) { /* not a bool expression */ }
        return false;
    }

    /**
     * Return the BV32 long value of a Z3 bit-vector constant, or
     * null if the expression is not a {@code BitVecNum}. Uses
     * {@code BitVecNum.getLong()} via reflection so we don't have
     * to import the concrete class.
     */
    private static Long bvConstValue(Object e) {
        if (e == null) return null;
        String n = e.getClass().getName();
        if (!n.equals("com.microsoft.z3.BitVecNum")) return null;
        try {
            Object v = e.getClass().getMethod("getLong").invoke(e);
            if (v instanceof Long l) return l;
            if (v instanceof Integer i) return i.longValue();
        } catch (Throwable t) { /* ignore */ }
        return null;
    }

    /**
     * Fold a binary op with two concrete BV32 operands. The
     * arithmetic matches the Z3 BV32 semantics (unsigned
     * wrap-around on overflow), so the constant we return is
     * the exact value Z3 would compute for the same operation.
     * For comparisons the result is a Z3 boolean constant
     * (built via {@code mkTrue()} / {@code mkFalse()} so the
     * short-circuit folds in {@code translateBinaryOp} fire).
     */
    private static Object foldConstBinary(BinaryOperator op, long lc, long rc) {
        long m32 = 0xFFFFFFFFL;
        long lv = lc & m32;
        long rv = rc & m32;
        Long result = null;
        switch (op) {
            case PLUS:    result = (lv + rv) & m32; break;
            case MINUS:   result = (lv - rv) & m32; break;
            case MULT:    result = (lv * rv) & m32; break;
            case DIV:     result = rv == 0 ? lv : ((long) Integer.divideUnsigned((int) lv, (int) rv)) & m32; break;
            case MOD:     result = rv == 0 ? lv : ((long) Integer.remainderUnsigned((int) lv, (int) rv)) & m32; break;
            case BITAND:  result = lv & rv; break;
            case BITOR:   result = lv | rv; break;
            case BITXOR:  result = lv ^ rv; break;
            case SHL:     result = (lv << (rv & 31)) & m32; break;
            case SHR:     result = lv >>> (rv & 31); break;
            default: return null;
        }
        if (result == null) return null;
        return Z3Solver.invokeContext("mkBV", (int) result.longValue(), 32);
    }

    /**
     * Fold a binary op where the left operand is a known
     * constant. Covers {@code 0 + x = x}, {@code 1 * x = x},
     * {@code 0 * x = 0}, {@code 0 - x = -x}, {@code x - 0 = x},
     * {@code 0 & x = 0}, {@code x & 0 = 0}, {@code 0 | x = x},
     * {@code x | 0 = x}, {@code 0 ^ x = x}, {@code x ^ 0 = x},
     * {@code x << 0 = x}, {@code x >> 0 = x}, {@code x < 0
     * (signed) = bool}, etc. Returns the folded Z3 expression
     * (either a constant or the surviving operand) or null when
     * no fold applies.
     */
    private static Object foldConstantOnLeft(BinaryOperator op, long lc, Object r) {
        long m32 = 0xFFFFFFFFL;
        long lv = lc & m32;
        switch (op) {
            case PLUS:    if (lv == 0) return r; break;
            case MINUS:   if (lv == 0) {
                // 0 - x -> we still need a BVSub, no fold
                return null;
            } break;
            case MULT:    if (lv == 0) return Z3Solver.invokeContext("mkBV", 0, 32);
                          if (lv == 1) return r; break;
            case BITAND:  if (lv == 0) return Z3Solver.invokeContext("mkBV", 0, 32); break;
            case BITOR:   if (lv == 0) return r; break;
            case BITXOR:  if (lv == 0) return r; break;
            case SHL:     if ((lv & 31) == 0) return r; break;
            case SHR:     if ((lv & 31) == 0) return r; break;
            default: return null;
        }
        return null;
    }

    /** Mirror of {@link #foldConstantOnLeft} for {@code x op const}. */
    private static Object foldConstantOnRight(BinaryOperator op, Object l, long rc) {
        long m32 = 0xFFFFFFFFL;
        long rv = rc & m32;
        switch (op) {
            case PLUS:    if (rv == 0) return l; break;
            case MINUS:   if (rv == 0) return l; break;
            case MULT:    if (rv == 0) return Z3Solver.invokeContext("mkBV", 0, 32);
                          if (rv == 1) return l; break;
            case BITAND:  if (rv == 0) return Z3Solver.invokeContext("mkBV", 0, 32); break;
            case BITOR:   if (rv == 0) return l; break;
            case BITXOR:  if (rv == 0) return l; break;
            case SHL:     if ((rv & 31) == 0) return l; break;
            case SHR:     if ((rv & 31) == 0) return l; break;
            default: return null;
        }
        return null;
    }

    /** Strip a null entry &mdash; most Z3 methods return null on
     *  unsupported shapes; we keep that contract and let the
     *  caller short-circuit. */
    private static Object mkNotNull(Object o) { return o; }

    /** Returns true iff the given instruction's type is "integer-like"
     *  (BV32 is the default for v1). */
    public static boolean isIntegerTyped(TacInstruction ins) {
        if (ins instanceof TacInstruction.BinaryOp b) {
            TacType t = b.target().type();
            return t == null || t instanceof TacType.Primitive;
        }
        if (ins instanceof TacInstruction.Assign a) {
            TacType t = a.target().type();
            return t == null || t instanceof TacType.Primitive;
        }
        return true;
    }

    /** Verify "is this BV32 expression unsign-greater-than-or-equal
     *  to limit?". Returns the Z3 model summary if SAT, null
     *  otherwise. Thin wrapper over {@link Z3Solver#checkUgeOverflow}
     *  for checkers that need "index >= size" reasoning. */
    public static String checkUgeOverflow(Object indexBV, long limit, String modelSummary) {
        if (indexBV == null) return null;
        return Z3Solver.checkUgeOverflow(indexBV, limit, modelSummary);
    }

    /**
     * Path-aware variant: ask Z3 "is there a value of
     * {@code indexBV} that is &ge; {@code limit} AND satisfies
     * every path constraint in {@code pathConstraints}?". The
     * constraints are Z3 {@code BoolExpr}s already built against
     * the same Z3 context (typically guards the checker collected
     * by walking the CFG backwards from the sink). Pass
     * {@code null} or an empty list to behave identically to the
     * no-constraint overload.
     */
    public static String checkUgeOverflow(Object indexBV, long limit,
                                          java.util.List<Object> pathConstraints,
                                          String modelSummary) {
        return checkUgeOverflow(indexBV, limit, pathConstraints, modelSummary, false);
    }

    /**
     * R62: signed-comparison variant. When the C-level path
     * conditions are signed comparisons
     * ({@code if (data < 10) { arr[data] }}), the unsigned
     * check {@code index u>= limit} interacts badly with the
     * signed path conditions: Z3 picks a negative witness
     * such as 0xFFFFFFFF that satisfies both
     * {@code index u>= limit} (because the high bit is set
     * in unsigned) and {@code index s< limit} (because the
     * high bit is set in signed too). The witness is
     * fictitious: the C compiler evaluates both
     * comparisons in the same signedness (signed for
     * {@code <}, unsigned for the OOB semantic at the
     * source-code level only when the index is
     * explicitly unsigned).
     *
     * <p>The signed variant uses {@code mkBVSLT} for the
     * overflow predicate, so the C-level signed path
     * condition and the C-level signed OOB check agree on
     * the sign of the witness, and the good-B2G case
     * {@code if (data < 10) { arr[data] }} correctly
     * returns UNSAT.</p>
     */
    public static String checkUgeOverflow(Object indexBV, long limit,
                                          java.util.List<Object> pathConstraints,
                                          String modelSummary,
                                          boolean useSigned) {
        if (indexBV == null) return null;
        return Z3Solver.checkUgeOverflow(indexBV, limit, pathConstraints, modelSummary, useSigned);
    }

    /**
     * R58: verify "can this BV32 expression produce a value
     * strictly less than {@code typeMin}?". Returns a Z3
     * model summary if SAT, null otherwise. Used by the
     * CWE-191 underflow detector to ask "is there a value
     * of the LHS that makes {@code lhs - rhs} (or
     * {@code lhs * rhs}) drop below the signed type's
     * minimum?". The caller adds the def-chain constraints
     * (e.g. {@code lhs = CHAR_MIN}) to {@code defConstraints}
     * so a concrete value (e.g. {@code data = -2}) can
     * suppress the finding.
     */
    public static String checkSlt(Object resultBV, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary) {
        return checkSlt(resultBV, typeMin, defConstraints, modelSummary, 32, true);
    }

    /**
     * R109: bit-width-aware checkSlt. Pass
     * {@code bitWidth=64} for 8-byte types so the BV64
     * underflow query is sound (the pre-R109 BV32 query
     * truncated the C-level signed min to BV32 and
     * silently rejected the CWE-191 8-byte underflow).
     */
    public static String checkSlt(Object resultBV, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth) {
        return checkSlt(resultBV, typeMin, defConstraints, modelSummary, bitWidth, true);
    }

    /**
     * R409: 6-arg overload with `narrowingSource` flag.
     * Delegates to {@link Z3Solver#checkSlt} with the
     * same flag. See the Z3Solver Javadoc for the
     * rationale.
     */
    public static String checkSlt(Object resultBV, long typeMin,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth,
                                  boolean narrowingSource) {
        if (resultBV == null) return null;
        return Z3Solver.checkSlt(resultBV, typeMin, defConstraints,
                modelSummary, bitWidth, narrowingSource);
    }

    /**
     * R460-13b (2026-08-12): signed-greater-than check
     * symmetric to {@link #checkSlt}. Asks Z3 "is there
     * a value of the symbolic operand that makes
     * {@code result} strictly greater than
     * {@code typeMax}?". Used by CWE-190 overflow
     * detection.
     */
    public static String checkSgt(Object resultBV, long typeMax,
                                  java.util.List<Object> defConstraints,
                                  String modelSummary,
                                  int bitWidth) {
        if (resultBV == null) return null;
        return Z3Solver.checkSgt(resultBV, typeMax, defConstraints,
                modelSummary, bitWidth);
    }

    /**
     * R460-13b (2026-08-12): same-width underflow check
     * (R437) wrapper. Asks Z3 "does {@code left - right}
     * signed-overflow at {@code bitWidth}?" via
     * {@code mkBVSubNoUnderflow}. This is the only
     * sound underflow check for the same-width case
     * (where BV32 wrap suppresses the result-slt
     * polarity-corrected check).
     */
    public static String checkSltSameWidth(Object leftBv, Object rightBv,
                                           int bitWidth,
                                           java.util.List<Object> defConstraints,
                                           String modelSummary) {
        if (leftBv == null || rightBv == null) return null;
        return Z3Solver.checkSltSameWidth(leftBv, rightBv, bitWidth,
                defConstraints, modelSummary);
    }

    /**
     * R460-13d (2026-08-12): same-width overflow check
     * for PLUS. Symmetric to {@link #checkSltSameWidth}.
     * Asks Z3 "does {@code left + right} signed-overflow
     * at {@code bitWidth}?" via {@code mkBVAddNoOverflow}.
     */
    public static String checkSgtSameWidth(Object leftBv, Object rightBv,
                                           int bitWidth,
                                           java.util.List<Object> defConstraints,
                                           String modelSummary) {
        if (leftBv == null || rightBv == null) return null;
        return Z3Solver.checkSgtSameWidth(leftBv, rightBv, bitWidth,
                defConstraints, modelSummary);
    }

    /**
     * R460-13d (2026-08-12): same-width overflow check
     * for MULT. Symmetric to {@link #checkSltSameWidth}.
     * Asks Z3 "does {@code left * right} signed-overflow
     * at {@code bitWidth}?" via {@code mkBVMulNoOverflow}.
     */
    public static String checkMultOverflow(Object leftBv, Object rightBv,
                                            int bitWidth,
                                            java.util.List<Object> defConstraints,
                                            String modelSummary) {
        if (leftBv == null || rightBv == null) return null;
        return Z3Solver.checkMultOverflow(leftBv, rightBv, bitWidth,
                defConstraints, modelSummary);
    }

    /**
     * Translate a {@link SuspiciousPath.PathCondition}
     * to a Z3 {@code BoolExpr}. The LHS {@link TacOperand.TacVar}
     * resolves to a BV32 variable (or a constant when the same
     * name was already bound via {@link #operand}); the RHS is a
     * long constant lifted to a 32-bit {@code BitVecNum}.
     *
     * <p>The comparison operator maps to the signed
     * Z3 predicates. R55 changed the original mixed
     * signed/unsigned (LT signed, GE unsigned) to a
     * fully-signed translation: a C-level guard like
     * {@code if (data >= 0 && data < 10)} compiles to two
     * path conditions, one GE and one LT. The GE side
     * must use signed comparison too, otherwise Z3 would
     * pick a value with a negative signed representation
     * (e.g. {@code 0xFFFFFFFF}) that satisfies
     * {@code data u>= 0} (always true) and
     * {@code data s< 10} (true for negative signed values)
     * &mdash; the conjunction of unsigned GE and signed LT
     * is non-empty in 32-bit arithmetic. Using signed
     * everywhere forces the C semantics: the index must
     * be a valid C-level int.</p>
     *
     * <ul>
     *   <li>{@code EQ} -&gt; {@code mkEq}</li>
     *   <li>{@code NEQ} -&gt; {@code mkNot(mkEq)} (matches C
     *       {@code !=} semantics on bitvectors; the previous
     *       implementation routed {@code NEQ} to {@code mkDistinct}
     *       which has subtly different "tuple" semantics on
     *       non-bitvector sorts)</li>
     *   <li>{@code LT} / {@code LE} / {@code GT} / {@code GE} -&gt;
     *       {@code mkBVSLT} / {@code mkBVSLE} / {@code mkBVSGT} /
     *       {@code mkBVSGE} (R55: all signed to match C
     *       semantics on the path conditions)</li>
     * </ul>
     *
     * <p>Returns {@code null} for any shape the translator does
     * not understand (LHS not a var, RHS not a long, ANY
     * operation). Callers should drop nulls before feeding the
     * list into {@link #checkUgeOverflow(Object, long, java.util.List, String)}.</p>
     */
    public static Object translatePathCondition(
            SuspiciousPath.PathCondition pc,
            Map<String, Object> varCache) {
        return translatePathCondition(pc, varCache, 32);
    }

    /**
     * R109: bit-width-aware path condition translation.
     * The pre-R109 version hard-coded BV32 for both the
     * LHS (a {@link TacVar}) and the RHS (a literal
     * {@code pc.rhs()}). For 8-byte types the LHS should
     * be BV64 and the RHS should be a {@code long} lifted
     * to BV64 (not the BV32 int truncation).
     */
    public static Object translatePathCondition(
            SuspiciousPath.PathCondition pc,
            Map<String, Object> varCache,
            int bitWidth) {
        if (pc == null) return null;
        if (pc.op() == Condition.Operation.ANY) return null;
        if (!(pc.lhs() instanceof TacOperand.TacVar)) return null;
        TacOperand.TacVar lhs = (TacOperand.TacVar) pc.lhs();
        Object lhsBv = operand(lhs, varCache, bitWidth);
        if (lhsBv == null) return null;
        Object rhsBv = bitWidth == 64
                ? Z3Solver.invokeContext("mkBV", pc.rhs(), 64)
                : Z3Solver.invokeContext("mkBV", (int) pc.rhs(), 32);
        if (rhsBv == null) return null;
        return switch (pc.op()) {
            case EQ  -> Z3Solver.invokeContext("mkEq", lhsBv, rhsBv);
            case NEQ -> {
                Object eq = Z3Solver.invokeContext("mkEq", lhsBv, rhsBv);
                yield (eq == null) ? null : Z3Solver.invokeContext("mkNot", eq);
            }
            case LT  -> Z3Solver.invokeContext("mkBVSLT", lhsBv, rhsBv);
            case LE  -> Z3Solver.invokeContext("mkBVSLE", lhsBv, rhsBv);
            case GT  -> Z3Solver.invokeContext("mkBVSGT", lhsBv, rhsBv);
            case GE  -> Z3Solver.invokeContext("mkBVSGE", lhsBv, rhsBv);
            default  -> null;
        };
    }

    /** Make a fresh Z3 BV32 variable cache. */
    public static Map<String, Object> newVarCache() {
        return new HashMap<>();
    }
}
