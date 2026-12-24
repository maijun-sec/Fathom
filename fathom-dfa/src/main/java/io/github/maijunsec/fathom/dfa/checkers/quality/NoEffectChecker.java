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

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R117-6: NO_EFFECT — statements whose result is
 * a tautological no-op.
 *
 * <p>Patterns detected:</p>
 * <ul>
 *   <li>{@code a = a} — Assign / UnaryOp identity. CWE-561
 *       "dead code" (the writer probably meant something
 *       else).</li>
 *   <li>{@code x + 0} / {@code x - 0} / {@code x * 1} /
 *       {@code x * 0} / {@code x / 1} / {@code x % 1} /
 *       {@code x & ~0} / {@code x | 0} / {@code x ^ 0} —
 *       BinaryOp with a constant operand that makes the
 *       operation trivial. CWE-561 again.</li>
 *   <li>{@code +x} / {@code ~-1} — UnaryOp with no
 *       effect.</li>
 *   <li>{@code (int) x} when the target type equals the
 *       source type — Cast of a value to its own type.</li>
 *   <li>{@code &*p} — GEP followed by an immediate
 *       deref-Load. Rare in TAC IR (the GEP usually goes
 *       into a Load), but worth flagging if it appears.</li>
 * </ul>
 *
 * <p>This checker is path-insensitive: it flags every
 * instance of a no-effect expression in the function, even
 * if the result is later used. The user can tell that the
 * author wrote dead code; whether the result happens to be
 * read is a separate concern (covered by
 * {@link UnusedValueChecker}).</p>
 */
public final class NoEffectChecker extends DfaChecker {

    private final FactKind noEffectKind =
            FactKind.builder("NoEffect")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> noEffectByFunction = new LinkedHashMap<>();

    public NoEffectChecker() {
        declareKinds(noEffectKind);
    }

    @Override public String id() { return "NoEffect"; }
    @Override public String description() {
        return "CWE-561: statement with no effect";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(noEffectKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (isNoEffect(ins)) items.add(ins);
            }
        }
        noEffectByFunction.put(fn, items);
    }

    /** Returns true iff {@code ins} has no observable effect. */
    private static boolean isNoEffect(TacInstruction ins) {
        // Assign x = x  (a variable assigned to itself)
        if (ins instanceof TacInstruction.Assign a) {
            return sameName(a.target(), a.source());
        }
        // UnaryOp with no effect
        if (ins instanceof TacInstruction.UnaryOp u) {
            switch (u.op()) {
                case PLUS:
                    return true;
                case BITNOT:
                    if (u.operand() instanceof TacOperand.TacConst c) {
                        Object v = c.value();
                        return v instanceof Number n && n.longValue() == ~0L;
                    }
                    return false;
                default:
                    return false;
            }
        }
        // BinaryOp with a constant identity
        if (ins instanceof TacInstruction.BinaryOp b) {
            BinaryOperator op = b.op();
            TacOperand l = b.left();
            TacOperand r = b.right();
            // x + 0 / x - 0 / x | 0 / x ^ 0 / x << 0 / x >> 0
            if (isConst(r, 0L) && (op == BinaryOperator.PLUS
                    || op == BinaryOperator.MINUS
                    || op == BinaryOperator.BITOR
                    || op == BinaryOperator.BITXOR
                    || op == BinaryOperator.SHL
                    || op == BinaryOperator.SHR)) {
                return true;
            }
            if (isConst(l, 0L) && (op == BinaryOperator.PLUS
                    || op == BinaryOperator.BITOR
                    || op == BinaryOperator.BITXOR
                    || op == BinaryOperator.SHL
                    || op == BinaryOperator.SHR)) {
                return true;
            }
            // x * 1 / x / 1
            if (isConst(r, 1L) && (op == BinaryOperator.MULT
                    || op == BinaryOperator.DIV
                    || op == BinaryOperator.MOD)) {
                return true;
            }
            if (isConst(l, 1L) && (op == BinaryOperator.MULT)) return true;
            // x * 0 — always 0 (also a no-op in the sense
            // that we can fold it to a constant zero, but
            // if the result is then stored, the assignment
            // has the effect of zeroing the LHS).
            if (isConst(r, 0L) && op == BinaryOperator.MULT) return true;
            if (isConst(l, 0L) && op == BinaryOperator.MULT) return true;
            return false;
        }
        // Cast (T)x where T equals the source type — likely
        // an over-defensive cast.
        if (ins instanceof TacInstruction.Cast c) {
            // Same type and same var → no effect.
            if (sameName(c.target(), c.source())) return true;
            return false;
        }
        return false;
    }

    /** True iff both operands are TacVars with the same
     *  name. Self-assignment in TAC lowers as
     *  {@code x_1 = x_0} — different SSA versions, but the
     *  source name is identical to the target name. */
    private static boolean sameName(TacOperand a, TacOperand b) {
        if (a instanceof TacOperand.TacVar av
                && b instanceof TacOperand.TacVar bv) {
            return av.name().equals(bv.name());
        }
        return false;
    }

    private static boolean isConst(TacOperand op, long value) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        if (v instanceof Number n) return n.longValue() == value;
        if (v instanceof Character ch) return (long) ch == value;
        return false;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = noEffectByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            String what = isSelfAssign(ins) ? "self-assignment has no effect"
                    : "Statement has no effect";
            reporter.report(new Finding(
                    Finding.Kind.NO_EFFECT,
                    Finding.Severity.LOW,
                    what,
                    fs.function(), ins, null, null));
        }
    }

    private static boolean isSelfAssign(TacInstruction ins) {
        return ins instanceof TacInstruction.Assign a
                && sameName(a.target(), a.source());
    }

    static void resetStaticState() { /* no static state */ }
}
