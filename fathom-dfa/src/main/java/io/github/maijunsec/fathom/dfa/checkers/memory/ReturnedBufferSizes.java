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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R436: how large is the buffer a function RETURNS?
 *
 * <p>A buffer does not have to be handed over as an argument - it can come
 * back through a return value:</p>
 *
 * <pre>
 *   static char *pick(void) { char buf[8]; return buf; }   // the size is HERE
 *   void f(void)            { char *p = pick();              // and read HERE
 *                              p[16] = 1; }                    // 16 into 8
 * </pre>
 *
 * <p>The reader of a capacity is {@link BufferSizeResolver}, and it reads the
 * body of <em>one</em> function - so the size of a buffer that was made in
 * another function did not travel, and the write past its end was measured
 * against nothing.</p>
 *
 * <p>This class is the program-level table: for every function of the program
 * it holds the capacity of the buffer that function returns.  It is keyed by
 * the <b>leaf name</b>, because that is what a call site writes - the same
 * name the call graph's index and the checkers' by-name tables use.</p>
 *
 * <h3>How the table is built</h3>
 *
 * <p>A function states one thing about itself: the buffer it hands back.  The
 * resolver of its own body knows the size of that buffer, and the table takes
 * the <b>tightest</b> of the answers - the same rule the table of the
 * file-scope capacities uses, and for the same reason: a capacity is an
 * upper bound on the size of a write, so the SMALLEST one is the one that
 * never hides a defect.  A function that returns two different buffers hands
 * the caller either of them, and the smaller one is the one that can
 * overflow.</p>
 *
 * <p>A function may also return <em>another function's</em> buffer, so the
 * table is built to a <b>fixed point</b>: the direct statements are the
 * starting point, and every round lets a function take the answer of the
 * function it hands back.  A bounded number of rounds keeps a cycle between
 * two functions from spinning.</p>
 *
 * <h3>Why this class lives in the rules layer</h3>
 *
 * <p>The table is built with {@link BufferSizeResolver}, and that reader is
 * the ONE reader of a capacity - a second reader here would be a second
 * verdict about the same shape.  The analysis layer must not depend on the
 * rules layer, so the table cannot live above it; it lives beside the reader
 * it uses.</p>
 */
public final class ReturnedBufferSizes {

    /** How many rounds the fixed point runs at most. */
    private static final int MAX_ROUNDS = 4;

    /** The leaf name of a function -> the capacity of the buffer it
     *  returns, in BYTES. */
    private final Map<String, Long> bytesByName;

    private ReturnedBufferSizes(Map<String, Long> bytesByName) {
        this.bytesByName = bytesByName;
    }

    /**
     * The capacities of the buffers the program's functions return.
     *
     * @param functions the functions of the program
     * @return the table
     */
    public static ReturnedBufferSizes of(Collection<TacFunction> functions) {
        ReturnedBufferSizes current =
                new ReturnedBufferSizes(new LinkedHashMap<>());
        if (functions == null || functions.isEmpty()) return current;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            ReturnedBufferSizes next = build(functions, current);
            if (next.sameAs(current)) return current;
            current = next;
        }
        return current;
    }

    /**
     * One round of the table: every function, measured by the resolver of
     * its own body.
     *
     * @param functions the functions of the program
     * @param previous  the table of the previous round - the resolvers of
     *                  this round consult it, so a function that returns
     *                  another function's buffer is measured one hop per
     *                  round
     * @return the new table
     */
    private static ReturnedBufferSizes build(Collection<TacFunction> functions,
                                             ReturnedBufferSizes previous) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (TacFunction fn : functions) {
            BufferSizeResolver resolver = BufferSizeResolver.forFunction(fn);
            // The resolver sees the PREVIOUS round, so a chain of returned
            // buffers is measured one hop per round.
            resolver.setReturnedSizes(previous);
            Long tightest = null;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Return r)) continue;
                    TacOperand value = r.value();
                    if (!(value instanceof TacOperand.TacVar v)) continue;
                    Long capacity = capacityOf(resolver, v);
                    if (capacity == null || capacity <= 0) continue;
                    if (tightest == null || capacity < tightest) {
                        tightest = capacity;
                    }
                }
            }
            if (tightest == null) continue;
            // Two functions with the same leaf name are two answers to the
            // same question - a call site writes the name, not the file.
            // The tightest of them is the answer that never hides a defect.
            out.merge(fn.name(), tightest, Math::min);
        }
        return new ReturnedBufferSizes(out);
    }

    /**
     * The capacity of the buffer a returned value names, in bytes.
     *
     * <p>The reader answers in ELEMENTS for a declared array and in BYTES for
     * an allocation, and the two have to meet: the byte count is what a
     * capacity IS, and the element size is what turns the element count into
     * it.  A pointer whose element size the program does not say has no byte
     * count - and then the answer is "unknown", never "zero".</p>
     *
     * @param resolver the resolver of the function that returns the value
     * @param value    the returned value
     * @return the capacity in bytes, or null when the program does not say
     */
    private static Long capacityOf(BufferSizeResolver resolver,
                                   TacOperand.TacVar value) {
        BufferSizeResolver.SizeResult sr = resolver.sizeOfWithUnit(value);
        if (sr.size == BufferSizeResolver.UNKNOWN_BOUND || sr.size <= 0) {
            return null;
        }
        if (sr.unit == BufferSizeResolver.Unit.BYTES) return sr.size;
        if (sr.unit == BufferSizeResolver.Unit.ELEMENTS) {
            int esz = BufferSizeResolver.elementSizeOfBuffer(value.type());
            if (esz <= 0) return null;
            return sr.size * esz;
        }
        return null;
    }

    /**
     * The capacity of the buffer a function returns, in bytes.
     *
     * @param calleeName the name the call site writes
     * @return the capacity in bytes, or null when the program does not say
     */
    public Long bytesOf(String calleeName) {
        if (calleeName == null) return null;
        return bytesByName.get(calleeName);
    }

    /** The capacities, keyed by the leaf name of the function. */
    public Map<String, Long> capacities() {
        return Collections.unmodifiableMap(bytesByName);
    }

    /**
     * Whether two tables say the same thing.
     *
     * @param other the other table
     * @return true when the answers are the same
     */
    private boolean sameAs(ReturnedBufferSizes other) {
        return bytesByName.equals(other.bytesByName);
    }
}
