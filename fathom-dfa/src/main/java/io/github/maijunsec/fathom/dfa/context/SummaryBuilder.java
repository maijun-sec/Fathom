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
package io.github.maijunsec.fathom.dfa.context;

import java.util.HashMap;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R260: computes a function's {@link FunctionSummary} from its TAC body.
 *
 * <p><b>Why this class exists.</b> {@link ContextSensitiveAnalyzer}
 * used to hand every context-sensitive instance an <em>empty</em>
 * summary. An empty summary has no rules, so every query against it
 * ("does the callee propagate parameter 0 to its return value?")
 * answered "no", and the whole k-CFA machinery had no observable
 * effect: raising {@code k} changed nothing except the instance
 * count. This builder turns a function body into the rule set the
 * consumers already expect.</p>
 *
 * <h3>What is computed</h3>
 * <ul>
 *   <li><b>{@code return-from-param[i]}</b> &mdash; the function returns
 *       a value that derives from parameter {@code i}. Produced when a
 *       {@code return} operand resolves, through assignments and
 *       casts, back to a parameter.</li>
 *   <li><b>{@code return-from-call[name]}</b> &mdash; the function
 *       returns the result of a call to {@code name}.</li>
 * </ul>
 *
 * <p>Anything the resolver cannot attribute (a load through a
 * pointer, a value from a global, a phi of several inputs) produces
 * <em>no</em> rule. A missing rule means "this summary does not
 * claim the value flows from a parameter", which is the conservative
 * direction for the null-propagation consumer.</p>
 *
 * <p>The summary is a property of the function <em>body</em>, not of
 * the context: the same function has the same summary under every
 * call chain. The context dimension lives in the instance identity,
 * not here.</p>
 */
public final class SummaryBuilder {

    private SummaryBuilder() {}

    /** Where a value came from. */
    private static final class Origin {
        /** Parameter index, or -1 when the value is not a parameter. */
        final int paramIndex;
        /** Callee name, or null when the value is not a call result. */
        final String callName;

        private Origin(int paramIndex, String callName) {
            this.paramIndex = paramIndex;
            this.callName = callName;
        }

        static Origin other() { return new Origin(-1, null); }
        static Origin param(int i) { return new Origin(i, null); }
        static Origin call(String name) { return new Origin(-1, name); }
    }

    /**
     * The SSA identity of a variable. Same shape as the points-to
     * key: a C identifier cannot contain {@code '@'}, so
     * {@code name@version} cannot collide with a variable literally
     * called {@code p_1}.
     */
    private static String varKey(TacOperand.TacVar v) {
        return v.name() + "@" + v.version();
    }

    /** Build the summary of a function body. */
    public static FunctionSummary build(TacFunction fn) {
        FunctionSummary.Builder b = FunctionSummary.builder();
        if (fn == null) return b.build();

        // parameter index by SSA identity
        Map<String, Integer> paramIndex = new HashMap<>();
        java.util.List<TacOperand.TacVar> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            paramIndex.put(varKey(params.get(i)), i);
        }

        // variable -> where its current value came from
        Map<String, Origin> origin = new HashMap<>();

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst) {
                    origin.put(varKey(dst), resolve(a.source(), paramIndex, origin));
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    origin.put(varKey(dst), resolve(c.source(), paramIndex, origin));
                } else if (ins instanceof TacInstruction.Load l
                        && l.target() instanceof TacOperand.TacVar dst) {
                    // a load reads memory: the value's origin is unknown
                    origin.put(varKey(dst), Origin.other());
                } else if (ins instanceof TacInstruction.GetElementPtr g) {
                    // GetElementPtr.target is already a TacVar, so an
                    // instanceof test on it would be an unconditional
                    // pattern - which -source 17 rejects.
                    origin.put(varKey(g.target()), Origin.other());
                } else if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar dst) {
                    origin.put(varKey(dst),
                            Origin.call(calleeName(call.function())));
                } else if (ins instanceof TacInstruction.Invoke inv
                        && inv.target() instanceof TacOperand.TacVar dst) {
                    origin.put(varKey(dst),
                            Origin.call(calleeName(inv.function())));
                }
            }
        }

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return r)) continue;
                Origin o = resolve(r.value(), paramIndex, origin);
                if (o == null) continue;
                if (o.paramIndex >= 0) {
                    b.returnFromParam(o.paramIndex);
                } else if (o.callName != null) {
                    b.returnFromCallReturn(o.callName);
                }
            }
        }
        return b.build();
    }

    /**
     * Resolve an operand to its origin. A parameter resolves to itself
     * (its index); any other variable resolves through the origin map
     * recorded while walking the body.
     */
    private static Origin resolve(TacOperand op,
                                  Map<String, Integer> paramIndex,
                                  Map<String, Origin> origin) {
        if (op == null) return null;
        if (!(op instanceof TacOperand.TacVar v)) {
            // a constant: not derived from a parameter
            return Origin.other();
        }
        Integer idx = paramIndex.get(varKey(v));
        if (idx != null) return Origin.param(idx);
        Origin known = origin.get(varKey(v));
        return known == null ? Origin.other() : known;
    }

    /** The callee name of a call, as it appears in the TAC. */
    private static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
