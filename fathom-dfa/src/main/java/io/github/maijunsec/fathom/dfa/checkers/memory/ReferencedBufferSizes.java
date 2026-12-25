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
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R443: how large is the buffer a callee hands back through a REFERENCE
 * parameter?
 *
 * <p>A buffer does not have to come back through a return value - a C++
 * reference parameter is a second way home, and the corpus uses it:</p>
 *
 * <pre>
 *   void badSource(char * &amp;data) { data = new char[10]; }   // the size is HERE
 *   void bad(void)  { char *data = NULL; badSource(data);      // and read HERE
 *                      memcpy(data, source, 11); }              // 11 into 10
 * </pre>
 *
 * <p>The reference is the caller's variable: the callee writes into the
 * caller's own storage, so after the call the caller holds the buffer the
 * callee made.  The reader of a capacity is {@link BufferSizeResolver}, and
 * it reads the body of <em>one</em> function - so the capacity of a buffer
 * that was made in another function did not travel, and the write past its
 * end was measured against nothing.</p>
 *
 * <p>This class is the program-level table: for every function of the
 * program it holds the capacity of the buffer that function hands back
 * through each of its reference parameters.  It is keyed by the <b>leaf
 * name</b>, because that is what a call site writes - the same name the
 * call graph's index and the checkers' by-name tables use.</p>
 *
 * <h3>What a function may say about a reference parameter</h3>
 *
 * <p>Three answers, and they are deliberately different:</p>
 *
 * <ul>
 *   <li><b>no entry</b> - the parameter is not a reference parameter at
 *       all, or the function never writes it.  The caller's variable keeps
 *       whatever it held, so there is no capacity to travel.</li>
 *   <li><b>{@link #UNKNOWN_CAPACITY}</b> - the function writes the
 *       parameter, but the program does not say how large the buffer is.
 *       The caller must not judge its own buffer against nothing, so the
 *       answer is "unknown" and not a number.</li>
 *   <li><b>a number of bytes</b> - the function writes the parameter with
 *       a buffer of that size, on every call.</li>
 * </ul>
 *
 * <p>The "on every call" part is the difference between a statement and a
 * guess: a write that only happens on one path leaves the caller's variable
 * with whatever it held before on the other path, and that value is the
 * caller's business, not the callee's.  So a statement is only made when
 * the write happens in the function's <b>entry block</b> - the instructions
 * of the entry block run before any branch, so the write has happened by
 * the time the function returns, on every path.</p>
 *
 * <p>Several writes are possible - a function can write the parameter
 * twice, and it can hand the parameter to another function that writes
 * through its own reference parameter.  The table keeps the <b>tightest</b>
 * of the answers: a capacity is an upper bound on the size of a write, so
 * the smallest one is the one that never hides a defect.</p>
 *
 * <p>The table is built to a <b>fixed point</b>: the direct statements are
 * the starting point, and every round lets a function take the answer of
 * the function it hands the parameter to.  A bounded number of rounds keeps
 * a cycle between two functions from spinning.</p>
 *
 * <h3>Why this class lives beside the reader</h3>
 *
 * <p>The table is built with {@link BufferSizeResolver}, and that reader is
 * the ONE reader of a capacity - a second reader here would be a second
 * verdict about the same shape.  The analysis layer must not depend on the
 * rules layer, so the table cannot live above it; it lives beside the reader
 * it uses, next to {@link ReturnedBufferSizes}, which answers the same
 * question for the other way home.</p>
 */
public final class ReferencedBufferSizes {

    /** The capacity of a reference parameter the program does not say. */
    public static final long UNKNOWN_CAPACITY = -1L;

    /** How many rounds the fixed point runs at most. */
    private static final int MAX_ROUNDS = 4;

    /** The leaf name of a function -> (the index of its reference
     *  parameter -> the capacity of the buffer it hands back, in BYTES;
     *  {@link #UNKNOWN_CAPACITY} when the program does not say). */
    private final Map<String, Map<Integer, Long>> bytesByCallee;

    private ReferencedBufferSizes(Map<String, Map<Integer, Long>> bytesByCallee) {
        this.bytesByCallee = bytesByCallee;
    }

    /**
     * The capacities of the buffers the program's functions hand back
     * through a reference parameter.
     *
     * @param functions the functions of the program
     * @return the table
     */
    public static ReferencedBufferSizes of(Collection<TacFunction> functions) {
        return of(functions, null);
    }

    /**
     * The capacities of the buffers the program's functions hand back
     * through a reference parameter.
     *
     * @param functions     the functions of the program
     * @param returnedSizes the capacities of the buffers the functions
     *                      RETURN - a callee that is handed a reference
     *                      parameter may also fill it with a buffer it
     *                      got back, and that capacity has to travel too
     * @return the table
     */
    public static ReferencedBufferSizes of(Collection<TacFunction> functions,
                                           ReturnedBufferSizes returnedSizes) {
        if (functions == null || functions.isEmpty()) {
            return new ReferencedBufferSizes(new LinkedHashMap<>());
        }
        // A program without a single reference parameter has nothing to
        // say here, and the table is built by reading every function of the
        // program - so the cheap question comes first.
        if (!hasReferenceParameter(functions)) {
            return new ReferencedBufferSizes(new LinkedHashMap<>());
        }
        ReferencedBufferSizes current =
                new ReferencedBufferSizes(new LinkedHashMap<>());
        for (int round = 0; round < MAX_ROUNDS; round++) {
            ReferencedBufferSizes next = build(functions, current, returnedSizes);
            if (next.sameAs(current)) return current;
            current = next;
        }
        return current;
    }

    /** Whether any function of the program takes a reference parameter. */
    private static boolean hasReferenceParameter(Collection<TacFunction> functions) {
        for (TacFunction fn : functions) {
            if (fn == null) continue;
            for (TacOperand.TacVar p : fn.parameters()) {
                if (p.type() instanceof TacType.Reference) return true;
            }
        }
        return false;
    }

    /**
     * One round of the table: every function, measured by the resolver of
     * its own body.
     *
     * @param functions     the functions of the program
     * @param previous      the table of the previous round - the statements
     *                      of this round consult it, so a chain of handed-on
     *                      reference parameters is measured one hop per
     *                      round
     * @param returnedSizes the capacities of the returned buffers
     * @return the new table
     */
    private static ReferencedBufferSizes build(Collection<TacFunction> functions,
                                                ReferencedBufferSizes previous,
                                                ReturnedBufferSizes returnedSizes) {
        Map<String, Map<Integer, Long>> out = new LinkedHashMap<>();
        for (TacFunction fn : functions) {
            if (fn == null) continue;
            Map<Integer, Long> mine = statementOf(fn, previous, returnedSizes);
            if (mine.isEmpty()) continue;
            // Two functions with the same leaf name are two answers to the
            // same question - a call site writes the name, not the file.
            // The tightest of them is the answer that never hides a defect.
            out.merge(fn.name(), mine, ReferencedBufferSizes::mergeTightest);
        }
        return new ReferencedBufferSizes(out);
    }

    /** The tightest of two statements about the same parameter. */
    private static Map<Integer, Long> mergeTightest(Map<Integer, Long> a,
                                                     Map<Integer, Long> b) {
        Map<Integer, Long> out = new LinkedHashMap<>(a);
        for (Map.Entry<Integer, Long> e : b.entrySet()) {
            Long old = out.get(e.getKey());
            Long fresh = e.getValue();
            if (old == null) {
                out.put(e.getKey(), fresh);
            } else if (old.longValue() == UNKNOWN_CAPACITY
                    || fresh.longValue() == UNKNOWN_CAPACITY) {
                // "Unknown" stays unknown: one statement that does not say
                // is enough to make the parameter's capacity unknown.
                out.put(e.getKey(), UNKNOWN_CAPACITY);
            } else {
                out.put(e.getKey(), Math.min(old, fresh));
            }
        }
        return out;
    }

    /**
     * The statement of one function about its reference parameters.
     *
     * @param fn           the function
     * @param previous     the table of the previous round
     * @param returnedSizes the capacities of the returned buffers
     * @return the index of each reference parameter -> its capacity
     */
    private static Map<Integer, Long> statementOf(TacFunction fn,
                                                  ReferencedBufferSizes previous,
                                                  ReturnedBufferSizes returnedSizes) {
        Map<Integer, Long> out = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return out;
        boolean anyReference = false;
        for (TacOperand.TacVar p : params) {
            if (p.type() instanceof TacType.Reference) { anyReference = true; break; }
        }
        if (!anyReference) return out;
        BufferSizeResolver resolver = BufferSizeResolver.forFunction(fn);
        if (returnedSizes != null) resolver.setReturnedSizes(returnedSizes);
        // The resolver sees the PREVIOUS round, so a chain of handed-on
        // reference parameters is measured one hop per round.
        resolver.setReferencedSizes(previous);
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (!(p.type() instanceof TacType.Reference)) continue;
            Long capacity = statementOfParameter(fn, resolver, p, previous);
            if (capacity != null) out.put(i, capacity);
        }
        return out;
    }

    /**
     * The statement of one function about ONE of its reference parameters.
     *
     * @param fn       the function
     * @param resolver the resolver of the function's own body
     * @param p        the reference parameter
     * @param previous the table of the previous round
     * @return the capacity in bytes, {@link #UNKNOWN_CAPACITY}, or null
     *         when the function never writes the parameter
     */
    private static Long statementOfParameter(TacFunction fn,
                                            BufferSizeResolver resolver,
                                            TacOperand.TacVar p,
                                            ReferencedBufferSizes previous) {
        Long tightest = null;
        boolean unknown = false;
        boolean always = false;
        int index = 0;
        for (TacBasicBlock block : fn.blocks()) {
            boolean entry = isEntry(fn, block, index);
            index++;
            for (TacInstruction ins : block.instructions()) {
                // (1) A write of the parameter itself.
                Write written = valueWrittenTo(p, ins);
                if (written != null) {
                    Long capacity = written.merged() ? null
                            : capacityOf(resolver, written.value());
                    if (capacity == null) {
                        // A merge of several values says nothing about the
                        // size of any of them.
                        unknown = true;
                    } else {
                        tightest = tightest == null ? capacity
                                : Math.min(tightest, capacity);
                    }
                    if (entry) always = true;
                    continue;
                }
                // (2) The parameter is handed to a callee that writes
                // through ITS reference parameter.
                Long handed = handedOn(fn, p, ins, previous);
                if (handed == null) continue;
                if (handed == UNKNOWN_CAPACITY) {
                    unknown = true;
                } else {
                    tightest = tightest == null ? handed
                            : Math.min(tightest, handed);
                }
                if (entry) always = true;
            }
        }
        if (unknown) return UNKNOWN_CAPACITY;
        if (tightest == null) return null;      // the function never writes it
        // A write that only happens on one path leaves the caller's
        // variable with whatever it held before on the other path, and
        // that value is the caller's business - so the callee says
        // nothing about it.
        if (!always) return UNKNOWN_CAPACITY;
        return tightest;
    }

    /**
     * Whether the block is the function's entry block - the instructions of
     * the entry block run before any branch, so a write there has happened
     * on every path.
     *
     * @param fn    the function
     * @param block the block
     * @param index the index of the block in the function's block order
     * @return true when the block is the entry block
     */
    private static boolean isEntry(TacFunction fn, TacBasicBlock block, int index) {
        if (block == null) return false;
        if (TacFunction.ENTRY_LABEL.equals(block.label())) return true;
        // The block order is the order the blocks were built in, and the
        // entry block is the first one.
        return index == 0;
    }

    /**
     * What an instruction writes into a reference parameter.
     *
     * @param value  the value written, or null when the instruction writes
     *               a MERGE of several values
     * @param merged true when the instruction writes a merge
     */
    private record Write(TacOperand value, boolean merged) { }

    /**
     * The value an instruction writes into the parameter, or null when the
     * instruction does not write it.
     *
     * <p>The parameter is matched by NAME: the IR numbers the versions of a
     * name apart, and a formal parameter has exactly one version, so the
     * name is the whole identity.  A merge says nothing - the value of a
     * merge is one of several values, and the size of the buffer behind
     * them is not one number.</p>
     *
     * @param p   the reference parameter
     * @param ins the instruction
     * @return the write, or null
     */
    private static Write valueWrittenTo(TacOperand.TacVar p,
                                        TacInstruction ins) {
        TacOperand.TacVar target = null;
        TacOperand value = null;
        boolean merged = false;
        if (ins instanceof TacInstruction.Assign a) {
            target = a.target() instanceof TacOperand.TacVar t ? t : null;
            value = a.source();
        } else if (ins instanceof TacInstruction.Cast c) {
            target = c.target() instanceof TacOperand.TacVar t ? t : null;
            value = c.source();
        } else if (ins instanceof TacInstruction.Call call) {
            target = call.target() instanceof TacOperand.TacVar t ? t : null;
            value = target;      // the value IS the result of the call
        } else if (ins instanceof TacInstruction.Phi phi) {
            target = phi.target() instanceof TacOperand.TacVar t ? t : null;
            merged = true;
        }
        if (target == null || !target.name().equals(p.name())) return null;
        return new Write(merged ? null : value, merged);
    }

    /**
     * The capacity the callee hands on: the parameter is passed to a callee
     * that writes through ITS reference parameter at the same position.
     *
     * @param fn       the function
     * @param p        the reference parameter
     * @param ins      the instruction
     * @param previous the table of the previous round
     * @return the capacity, {@link #UNKNOWN_CAPACITY}, or null when the
     *         callee's parameter at that position is not a reference
     */
    private static Long handedOn(TacFunction fn, TacOperand.TacVar p,
                                 TacInstruction ins,
                                 ReferencedBufferSizes previous) {
        if (!(ins instanceof TacInstruction.Call call)) return null;
        String name = CalleeTargets.operandName(call.function());
        if (name == null) return null;
        List<TacOperand> args = call.arguments();
        for (int i = 0; i < args.size(); i++) {
            TacOperand arg = args.get(i);
            if (!(arg instanceof TacOperand.TacVar av)) continue;
            if (!av.name().equals(p.name())) continue;
            Long capacity = previous.bytesOf(name, i);
            if (capacity == null) continue;   // not a reference parameter there
            return capacity;
        }
        return null;
    }

    /**
     * The capacity of the buffer a written value names, in bytes.
     *
     * <p>The reader answers in ELEMENTS for a declared array and in BYTES
     * for an allocation, and the two have to meet: the byte count is what
     * a capacity IS, and the element size is what turns the element count
     * into it.  A pointer whose element size the program does not say has
     * no byte count - and then the answer is "unknown", never "zero".</p>
     *
     * @param resolver the resolver of the function that writes the value
     * @param value    the written value
     * @return the capacity in bytes, or null when the program does not say
     */
    private static Long capacityOf(BufferSizeResolver resolver,
                                   TacOperand value) {
        if (!(value instanceof TacOperand.TacVar v)) return null;
        BufferSizeResolver.SizeResult sr = resolver.sizeOfWithUnit(v);
        if (sr.size == BufferSizeResolver.UNKNOWN_BOUND || sr.size <= 0) {
            return null;
        }
        if (sr.unit == BufferSizeResolver.Unit.BYTES) return sr.size;
        if (sr.unit == BufferSizeResolver.Unit.ELEMENTS) {
            int esz = BufferSizeResolver.elementSizeOfBuffer(v.type());
            if (esz <= 0) return null;
            try {
                return Math.multiplyExact(sr.size, esz);
            } catch (ArithmeticException overflow) {
                return null;
            }
        }
        return null;
    }

    /**
     * The capacity of the buffer a callee hands back through the reference
     * parameter at the given index.
     *
     * @param calleeName the name the call site writes
     * @param index      the index of the formal parameter
     * @return the capacity in bytes, {@link #UNKNOWN_CAPACITY} when the
     *         program does not say, or null when the parameter is not a
     *         reference parameter
     */
    public Long bytesOf(String calleeName, int index) {
        if (calleeName == null) return null;
        Map<Integer, Long> perParam = bytesByCallee.get(calleeName);
        if (perParam == null) return null;
        return perParam.get(index);
    }

    /** The statements, keyed by the leaf name of the function. */
    public Map<String, Map<Integer, Long>> statements() {
        return Collections.unmodifiableMap(bytesByCallee);
    }

    /** Whether the table says nothing at all. */
    public boolean isEmpty() {
        return bytesByCallee.isEmpty();
    }

    /**
     * Whether two tables say the same thing.
     *
     * @param other the other table
     * @return true when the answers are the same
     */
    private boolean sameAs(ReferencedBufferSizes other) {
        return bytesByCallee.equals(other.bytesByCallee);
    }
}
