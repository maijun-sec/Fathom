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
package org.fathom.dfa.analyze;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.dfa.analyze.constant.ConstantFacts;

/**
 * R301: how many bytes a function writes into each of its formal
 * parameters.
 *
 * <p>This is the <b>callee's statement about itself</b>. Its counterpart
 * is the caller's statement at one call site - "the buffer I pass here
 * holds this many bytes" - and the two are deliberately kept apart.
 * Conflating them is the mistake the summary machinery warns about: the
 * callee's facts get overwritten by one caller's facts, and the next
 * caller reads the first caller's answer.</p>
 *
 * <p>Keeping them apart is also what makes the check <em>domain
 * sensitive</em> for free: the caller judges its own argument against
 * the callee's statement, so two callers of one helper with different
 * buffer sizes get different verdicts, and the verdict lands on the
 * caller - the function that owns the too-small buffer.</p>
 *
 * <p>Ported in shape from Plumb's {@code org.plumb.dfa.summary.FunctionSummary}
 * (the callee-side summary of the operations on each formal parameter)
 * and its {@code org.plumb.dfa.summary.CallSiteBinding} (the caller-side
 * binding). Plumb's summary carries taint operations per formal
 * parameter; the port carries the number of <em>bytes</em> a copy writes
 * into each formal parameter, because that is the question the
 * buffer-overflow checker asks.</p>
 *
 * <p>Only the copy family with a <b>constant</b> size is counted -
 * {@code memcpy} / {@code memmove} / {@code wmemcpy} / {@code wmemmove}
 * and {@code strncpy} / {@code strncat} / {@code wcsncpy} / {@code
 * wcsncat}. A copy whose size the callee cannot pin down says nothing
 * about the size of the write, and a write of an unknown size is exactly
 * the shape that would turn a sound check into a guessing one.</p>
 */
public final class ParameterWriteSizes {

    /** Formal parameter index -> bytes written into that parameter's buffer. */
    private final Map<Integer, Long> bytesByFormal;

    private ParameterWriteSizes(Map<Integer, Long> bytesByFormal) {
        this.bytesByFormal = bytesByFormal;
    }

    /**
     * The answer for one function.
     *
     * @param fn the function
     */
    public static ParameterWriteSizes of(TacFunction fn) {
        Map<Integer, Long> bytes = new LinkedHashMap<>();
        if (fn == null) return new ParameterWriteSizes(bytes);
        List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return new ParameterWriteSizes(bytes);
        // The constant facts are only needed when a size argument is not
        // a literal, so they are built on demand.
        ConstantFacts[] facts = new ConstantFacts[1];
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String name = CalleeTargets.sinkOperandName(c.function());
                if (name == null) continue;
                int sizeArg = sizeArgumentOf(name);
                if (sizeArg < 0) continue;
                if (c.arguments().size() <= sizeArg) continue;
                Long size = numberOf(c.arguments().get(sizeArg), facts, fn);
                if (size == null || size <= 0) continue;
                if (c.arguments().isEmpty()) continue;
                // Where the copy lands: the formal parameter whose buffer
                // it writes. A path inside the pointee is ignored on
                // purpose - the write then counts from the start of the
                // buffer, which under-reports and never over-reports.
                ParameterTargets.Target target =
                        ParameterTargets.of(fn, c.arguments().get(0), params);
                if (target == null) continue;
                bytes.merge(target.parameter(), size, Math::max);
            }
        }
        return new ParameterWriteSizes(bytes);
    }

    /**
     * The bytes the function writes into the given formal parameter's
     * buffer, or null when it writes nothing there.
     *
     * @param formalIndex the index of the formal parameter
     */
    public Long bytesFor(int formalIndex) {
        return bytesByFormal.get(formalIndex);
    }

    /** True when the function writes into no formal parameter at all. */
    public boolean isEmpty() {
        return bytesByFormal.isEmpty();
    }

    /**
     * The argument that carries the size of a copy, or -1 when the callee
     * is not a copy with a bounded size.
     */
    private static int sizeArgumentOf(String name) {
        String low = name.toLowerCase(java.util.Locale.ROOT);
        if (low.startsWith("memcpy") || low.startsWith("memmove")
                || low.startsWith("wmemcpy") || low.startsWith("wmemmove")
                || low.startsWith("strncpy") || low.startsWith("strncat")
                || low.startsWith("wcsncpy") || low.startsWith("wcsncat")) {
            return 2;
        }
        return -1;
    }

    /**
     * The numeric value of the operand, when it is one.
     *
     * <p>A literal is read directly; anything else goes through the
     * function's constant facts, which fold the shapes a size argument
     * takes in practice ({@code 10 * sizeof(int)}).</p>
     */
    private static Long numberOf(TacOperand op, ConstantFacts[] facts, TacFunction fn) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i) return i.longValue();
            if (v instanceof Long l) return l;
        }
        if (facts[0] == null) facts[0] = ConstantFacts.of(fn);
        Optional<Number> n = facts[0].asNumberConst(op);
        return n.isPresent() ? n.get().longValue() : null;
    }
}
