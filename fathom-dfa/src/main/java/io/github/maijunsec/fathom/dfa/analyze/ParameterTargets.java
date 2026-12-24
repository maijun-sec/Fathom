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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R301: the place an operand designates inside a function's formal
 * parameters.
 *
 * <p>Two questions live here, and they are one question asked from two
 * sides:</p>
 *
 * <ul>
 *   <li><b>which formal parameter is this operand?</b> - the operand
 *       <em>is</em> the parameter;</li>
 *   <li><b>which formal parameter's pointee does this address
 *       designate?</b> - the address is the parameter, a load of it,
 *       or an element of it.</li>
 * </ul>
 *
 * <p>The reader was lifted out of {@link ParamWriteTaintCauses} so that
 * the taint side and the buffer-overflow side answer it the same way.
 * Two readers of one shape drift apart, and the drift shows up as a
 * flow that is silent on one side and reported on the other - the
 * failure mode the R300 round spent its whole budget on.</p>
 *
 * <p>The path inside the pointee is written the way R277/R278 write it:
 * a literal index keeps its text, and an index the callee receives as a
 * formal parameter is written as {@code "$"} followed by the parameter
 * index, so that the call site can substitute the value the caller
 * passed.</p>
 */
public final class ParameterTargets {

    private ParameterTargets() { }

    /**
     * A place inside a formal parameter's pointee.
     *
     * @param parameter the index of the formal parameter
     * @param path      the path inside the pointee, empty when the whole
     *                  pointee is meant
     */
    public record Target(int parameter, List<String> path) { }

    /**
     * The index of the formal parameter the operand is, or -1.
     *
     * <p>The match is by name: the IR numbers the versions of a name
     * apart, but a formal parameter has exactly one version, so the
     * name is the whole identity.</p>
     */
    public static int parameterIndex(TacOperand op, List<TacOperand.TacVar> params) {
        if (!(op instanceof TacOperand.TacVar v)) return -1;
        for (int i = 0; i < params.size(); i++) {
            if (params.get(i).name().equals(v.name())) return i;
        }
        return -1;
    }

    /**
     * The place the address designates, relative to a formal parameter.
     *
     * <p>The path is walked from the address outwards, the same way the
     * element path of a read is: a GEP appends its indices to the path
     * of its base, and a load continues the path of the address it read
     * from.  That is what makes a path of more than one step visible -
     * {@code slot[1][2] = v;} lowers to</p>
     *
     * <pre>
     *   gep_0 = gep slot_0, 1
     *   load_0 = *(gep_0)
     *   gep_1 = gep load_0, 2
     *   *(gep_1) = v_0
     * </pre>
     *
     * <p>and the path inside the pointee is {@code [1, 2]}: the outer GEP
     * contributes the last step, because the path of a read is built the
     * same way round.</p>
     *
     * <p>The walk only succeeds when it ends at a formal parameter.  A
     * path through a local array is a path of the callee's own storage,
     * which the caller has no say over, so it is not a write through a
     * parameter at all.</p>
     *
     * @return the target, or null when the address designates no formal
     */
    public static Target of(TacFunction fn, TacOperand addr,
                     List<TacOperand.TacVar> params) {
        return of(fn, addr, params, 0);
    }

    /** The walk, with a depth guard against a cyclic chain. */
    private static Target of(TacFunction fn, TacOperand addr,
                             List<TacOperand.TacVar> params, int depth) {
        if (addr == null || depth > 8) return null;
        if (!(addr instanceof TacOperand.TacVar av)) return null;
        TacInstruction def = definitionOf(fn, av);
        if (def instanceof TacInstruction.GetElementPtr g) {
            Target inner = of(fn, g.base(), params, depth + 1);
            if (inner == null) return null;
            List<String> rel = new ArrayList<>(inner.path());
            for (TacOperand idx : g.indices()) {
                String text = indexText(fn, idx, params);
                if (text == null) return null;
                rel.add(text);
            }
            return new Target(inner.parameter(), List.copyOf(rel));
        }
        if (def instanceof TacInstruction.Load ld) {
            // The address was read from memory, so the path continues
            // from the place it was read from.
            return of(fn, ld.address(), params, depth + 1);
        }
        int base = parameterIndexOf(fn, addr, params, 0);
        if (base < 0) return null;
        return new Target(base, List.of());
    }

    /**
     * The index of the formal parameter the operand is, following a cast.
     */
    public static int parameterIndexOf(TacFunction fn, TacOperand op,
                                List<TacOperand.TacVar> params, int depth) {
        if (op == null || depth > 4) return -1;
        if (!(op instanceof TacOperand.TacVar v)) return -1;
        int idx = parameterIndex(v, params);
        if (idx >= 0) return idx;
        TacInstruction def = definitionOf(fn, v);
        if (def instanceof TacInstruction.Cast c) {
            return parameterIndexOf(fn, c.source(), params, depth + 1);
        }
        return -1;
    }

    /**
     * How an index of a relative path is written down.
     *
     * <p>A literal index keeps its text; an index the callee receives as a
     * formal parameter is written as {@code "$"} and the parameter index,
     * so the call site can substitute the value the caller passed.</p>
     */
    public static String indexText(TacFunction fn, TacOperand idx,
                            List<TacOperand.TacVar> params) {
        if (idx instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer || v instanceof Long) {
                return c.toString();
            }
            return null;
        }
        if (idx instanceof TacOperand.TacVar v) {
            int p = parameterIndex(v, params);
            if (p >= 0) return "$" + p;
        }
        return null;
    }

    /**
     * The instruction that defines the variable.
     *
     * <p>The version is matched first, because the IR numbers the versions
     * of a name apart; a name without a version match falls back to the
     * first definition of the name, which is the conservative direction.</p>
     */
    public static TacInstruction definitionOf(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction byName = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = targetOf(ins);
                if (dst == null || !dst.name().equals(v.name())) continue;
                if (dst.version() == v.version()) return ins;
                if (byName == null) byName = ins;
            }
        }
        return byName;
    }

    /** The variable an instruction defines, or null. */
    public static TacOperand.TacVar targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) {
            return a.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Cast c) {
            return c.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Call c) {
            return c.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.InsertValue iv) {
            return iv.target();
        }
        if (ins instanceof TacInstruction.Load ld) {
            return ld.target() instanceof TacOperand.TacVar v ? v : null;
        }
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) {
            // The GEP's target is already a TacVar, so an instanceof on
            // it would be an unconditional pattern - a Java 21 form the
            // module does not compile with.
            return g.target();
        }
        return null;
    }
}
