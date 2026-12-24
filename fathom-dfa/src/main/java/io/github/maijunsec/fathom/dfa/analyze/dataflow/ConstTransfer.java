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

import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 (2026-08-11): const-propagation transfer function.
 *
 * <p>For each TAC instruction, computes the out-fact
 * for the produced variable(s) from the in-fact of the
 * operands. Default: pass-through (the produced var
 * keeps whatever in-fact it had).</p>
 *
 * <p>Special cases:
 * <ul>
 *   <li>{@link TacInstruction.Assign dst = src} — if src
 *       is a {@link TacOperand.TacConst}, the out-fact is
 *       the corresponding {@link ConstValue}. If src is
 *       a {@link TacOperand.TacVar}, the out-fact is the
 *       in-fact of src (joined with the existing out-fact).</li>
 *   <li>{@link TacInstruction.BinaryOp dst = op(left, right)}
 *       — if both operands are const, fold the operation
 *       and produce a new const. Otherwise, out-fact is
 *       UNKNOWN.</li>
 *   <li>{@link TacInstruction.Call} — out-fact is UNKNOWN
 *       (calls may modify the target through side effects;
 *       the L1 engine can't know what).</li>
 * </ul>
 *
 * <p>Implements {@link RefinedTransfer} so the engine
 * can pass the per-var fact map to the transfer
 * function. Used to fold BinaryOp when both operands
 * are known consts.</p>
 */
public class ConstTransfer implements RefinedTransfer<ConstValue> {

    @Override
    public ConstValue transferInstruction(TacInstruction ins, ConstValue in) {
        if (ins instanceof TacInstruction.Assign a) {
            return transferAssign(a);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            // Basic version: not const-folded. The
            // RefinedTransfer hook below does the fold
            // when both operands are const.
            return ConstValue.UNKNOWN;
        }
        if (ins instanceof TacInstruction.Cast c) {
            return transferCast(c, in);
        }
        if (ins instanceof TacInstruction.UnaryOp u) {
            return transferUnaryOp(u, in);
        }
        if (ins instanceof TacInstruction.Call
                || ins instanceof TacInstruction.Invoke) {
            return ConstValue.UNKNOWN;
        }
        if (ins instanceof TacInstruction.Alloca) {
            return ConstValue.UNKNOWN;
        }
        // Default: pass-through
        return in;
    }

    @Override
    public ConstValue transferWithFacts(TacInstruction ins, ConstValue outFact,
                                        Map<TacOperand.TacVar, ConstValue> facts) {
        if (ins instanceof TacInstruction.Assign a) {
            return transferAssignWithFacts(a, facts);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return transferBinaryOpWithFacts(b, facts);
        }
        return outFact;
    }

    private ConstValue transferAssign(TacInstruction.Assign a) {
        TacOperand src = a.source();
        if (src instanceof TacOperand.TacConst tc) {
            return constOf(tc.value());
        }
        return ConstValue.UNKNOWN;
    }

    private ConstValue transferAssignWithFacts(TacInstruction.Assign a,
                                               Map<TacOperand.TacVar, ConstValue> facts) {
        TacOperand src = a.source();
        if (src instanceof TacOperand.TacConst tc) {
            return constOf(tc.value());
        }
        if (src instanceof TacOperand.TacVar tv) {
            // Look up the source's fact.
            ConstValue srcFact = facts.get(tv);
            if (srcFact == null) {
                // Try name-only fallback
                for (Map.Entry<TacOperand.TacVar, ConstValue> e :
                        facts.entrySet()) {
                    if (e.getKey().name().equals(tv.name())) {
                        srcFact = e.getValue();
                        break;
                    }
                }
            }
            return srcFact != null ? srcFact : ConstValue.UNKNOWN;
        }
        return ConstValue.UNKNOWN;
    }

    private ConstValue transferBinaryOpWithFacts(TacInstruction.BinaryOp b,
                                                 Map<TacOperand.TacVar, ConstValue> facts) {
        ConstValue lv = lookupFact(b.left(), facts);
        ConstValue rv = lookupFact(b.right(), facts);
        if (lv == null || lv.isUnknown() || rv == null || rv.isUnknown()) {
            return ConstValue.UNKNOWN;
        }
        // Both const — try to fold.
        return foldBinaryOp(b.op(), lv, rv);
    }

    private ConstValue lookupFact(TacOperand op,
                                  Map<TacOperand.TacVar, ConstValue> facts) {
        if (op instanceof TacOperand.TacConst tc) {
            return constOf(tc.value());
        }
        if (op instanceof TacOperand.TacVar tv) {
            ConstValue v = facts.get(tv);
            if (v != null) return v;
            for (Map.Entry<TacOperand.TacVar, ConstValue> e :
                    facts.entrySet()) {
                if (e.getKey().name().equals(tv.name())) {
                    return e.getValue();
                }
            }
        }
        return null;
    }

    private ConstValue foldBinaryOp(BinaryOperator op,
                                     ConstValue lv, ConstValue rv) {
        // Integer / long fold
        if ((lv.kind == ConstValue.Kind.INT || lv.kind == ConstValue.Kind.LONG)
                && (rv.kind == ConstValue.Kind.INT || rv.kind == ConstValue.Kind.LONG)) {
            long a = lv.longVal, b = rv.longVal;
            return switch (op) {
                case PLUS -> ConstValue.ofLong(a + b);
                case MINUS -> ConstValue.ofLong(a - b);
                case MULT -> ConstValue.ofLong(a * b);
                case BITAND -> ConstValue.ofLong(a & b);
                case BITOR  -> ConstValue.ofLong(a | b);
                case BITXOR -> ConstValue.ofLong(a ^ b);
                case SHL -> ConstValue.ofLong(a << b);
                case SHR -> ConstValue.ofLong(a >> b);
                default -> ConstValue.UNKNOWN;
            };
        }
        return ConstValue.UNKNOWN;
    }

    private ConstValue transferCast(TacInstruction.Cast c, ConstValue in) {
        return in;
    }

    private ConstValue transferUnaryOp(TacInstruction.UnaryOp u,
                                       ConstValue in) {
        return ConstValue.UNKNOWN;
    }

    @Override
    public ConstValue propagateArgument(TacOperand arg, ConstValue argFact,
                                       ConstValue calleeParamFact) {
        if (argFact == null || argFact.isUnknown()) {
            return calleeParamFact;
        }
        if (calleeParamFact == null || calleeParamFact.isUnknown()) {
            return argFact;
        }
        // Both specific: if they agree, keep; if they
        // disagree, UNKNOWN (conflict — different call
        // sites gave different values).
        return argFact.equals(calleeParamFact)
                ? argFact : ConstValue.UNKNOWN;
    }

    @Override
    public ConstValue propagateReturn(ConstValue returnFact,
                                      ConstValue callerTargetFact) {
        if (returnFact == null || returnFact.isUnknown()) {
            return callerTargetFact;
        }
        return returnFact;
    }

    @Override
    public ConstValue join(ConstValue a, ConstValue b) {
        // For const, "more specific" wins; if both
        // specific and disagree, UNKNOWN.
        if (a == null) return b;
        if (b == null) return a;
        if (a.isUnknown()) return b;
        if (b.isUnknown()) return a;
        if (a.isConflict()) return b;
        if (b.isConflict()) return a;
        return a;
    }

    private ConstValue constOf(Object v) {
        if (v == null) return ConstValue.UNKNOWN;
        if (v instanceof Integer i) return ConstValue.ofInt(i);
        if (v instanceof Long l) return ConstValue.ofLong(l);
        if (v instanceof Short s) return ConstValue.ofInt(s);
        if (v instanceof Byte b) return ConstValue.ofInt(b);
        if (v instanceof Character c) return ConstValue.ofInt(c);
        if (v instanceof Float f) return ConstValue.ofFloat(f);
        if (v instanceof Double d) return ConstValue.ofDouble(d);
        if (v instanceof Boolean bo) return ConstValue.ofBoolean(bo);
        if (v instanceof String s) return ConstValue.ofString(s);
        return ConstValue.UNKNOWN;
    }

    /**
     * R460 (2026-08-11): const-fold a literal at the
     * engine's literalToValue hook. Used by
     * {@link DataFlowEngine#analyzeInter} to propagate
     * literal args (e.g. {@code inner(7)}) into the
     * callee's param fact.
     */
    @Override
    public ConstValue literalToValue(
            io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst tc) {
        if (tc == null) return ConstValue.UNKNOWN;
        return constOf(tc.value());
    }
}
