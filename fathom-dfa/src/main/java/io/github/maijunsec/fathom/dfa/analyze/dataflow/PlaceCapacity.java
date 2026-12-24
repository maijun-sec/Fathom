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

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R336: how many bytes a place can hold.
 *
 * <p>A buffer overflow is a comparison between two numbers: how much
 * the copy writes, and how much the destination can take.  The second
 * number comes from one of two places:</p>
 *
 * <ul>
 *   <li><b>The static type of the place.</b>  A destination that is an
 *       array, a struct or a union carries its own size in its type:
 *       {@code char first[16]} is sixteen bytes, whatever the pointer
 *       that reaches it.  This is the case the Juliet
 *       {@code type_overrun_memcpy} family is built on - the copy takes
 *       the size of the WHOLE object and writes it into a FIELD of it.
 *       The field's type survives the front end even when the struct
 *       lives on the heap, so the same number answers both the stack
 *       and the heap form.</li>
 *
 *   <li><b>The allocation the pointer points at.</b>  A destination
 *       that is a plain pointer has no size of its own - the size of
 *       the object it points at is the size of the allocation.  The
 *       allocation is found by walking the definition chain back to
 *       the allocator call: {@code data = (char *)malloc(50)} lowers
 *       to a call, a cast and an assignment, and the three hops have
 *       to be followed to reach the number.</li>
 * </ul>
 *
 * <h3>Why the walk is SSA-exact</h3>
 *
 * <p>{@link BufferSizeSummary} keys its sizes by the BARE variable
 * name, so two allocations of the same name inside one function
 * collide - the Juliet CWE-805 struct family is exactly that shape
 * ({@code bad} and {@code good} are two {@code ALLOCA} calls, and the
 * bare-name table keeps only one of them).  A capacity that is
 * measured against the wrong allocation is not a missed finding, it is
 * a false positive on a correct program.  This reader keys every step
 * by {@code name#version}, so each definition is its own fact, and a
 * name with two definitions of the same version is reported as
 * unknown rather than guessed.</p>
 *
 * <p>"Not known" is carried as its own value throughout.  A place
 * whose capacity cannot be pinned down makes the caller stay quiet -
 * it never makes the caller report.</p>
 *
 * <h3>What is deliberately not covered</h3>
 *
 * <ul>
 *   <li>the capacity of a FIELD reached through a pointer - the
 *       static type of the field answers that, but the allocation
 *       walk does not (it would have to know the field's offset
 *       inside the object);</li>
 *   <li>allocators whose size is not a constant ({@code malloc(n)}
 *       with a computed {@code n});</li>
 *   <li>{@code alloca} and {@code strdup} - the allocator list is
 *       the one {@link BufferSizeComputer} uses, so the two readers
 *       agree on which calls allocate.</li>
 * </ul>
 */
public final class PlaceCapacity {

    /** The capacity of a place is not known. */
    public static final int UNKNOWN = -1;

    /**
     * The capacity of a place, and where the number came from.
     *
     * @param bytes the number of bytes the place can hold
     * @param heap {@code true} when the number came from an allocation
     *     (the place is on the heap), {@code false} when it came from
     *     the static type (the place is a local or a field)
     */
    public record Capacity(int bytes, boolean heap) {

        /** The capacity is not known. */
        public static final Capacity UNKNOWN_CAPACITY = new Capacity(UNKNOWN, false);

        /** True when the capacity is a number we know. */
        public boolean known() {
            return bytes > 0;
        }
    }

    /** {@code name#version} -> the instruction that defines it. */
    private final Map<String, TacInstruction> defs = new LinkedHashMap<>();

    /** {@code name#version} -> the size of the allocation it holds. */
    private final Map<String, Long> allocBytes = new LinkedHashMap<>();

    /** {@code name#version} -> defined more than once, so it is unknown. */
    private final Set<String> ambiguous = new HashSet<>();

    /** The function this model describes. */
    private final TacFunction fn;

    private PlaceCapacity(TacFunction fn) {
        this.fn = fn;
    }

    /**
     * Build the capacity model of one function.
     *
     * @param fn the function
     * @return the model
     */
    public static PlaceCapacity forFunction(TacFunction fn) {
        PlaceCapacity pc = new PlaceCapacity(fn);
        if (fn == null) return pc;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                pc.recordDefinition(ins);
            }
        }
        return pc;
    }

    /**
     * The capacity of the place an operand names.
     *
     * @param op the operand
     * @return the capacity, or {@link Capacity#UNKNOWN_CAPACITY} when
     *     the place has no known size
     */
    public Capacity capacityOf(TacOperand op) {
        if (!(op instanceof TacOperand.TacVar v)) {
            return Capacity.UNKNOWN_CAPACITY;
        }
        // The static type first: an array, a struct or a union knows
        // its own size, and that number is exact.
        int typed = staticBytes(v.type());
        if (typed > 0) {
            return new Capacity(typed, false);
        }
        // Otherwise the place is a pointer, and its size is the size
        // of the allocation it points at.
        Size size = sizeOf(v, new HashSet<>());
        if (size.nullPointer() || size.bytes() <= 0) {
            return Capacity.UNKNOWN_CAPACITY;
        }
        return new Capacity((int) size.bytes(), true);
    }

    /** The size of a type that is a place of its own, or -1. */
    private static int staticBytes(TacType t) {
        if (t instanceof TacType.Array || t instanceof TacType.Struct
                || t instanceof TacType.Union) {
            int sz = t.sizeBytes();
            return sz > 0 ? sz : UNKNOWN;
        }
        return UNKNOWN;
    }

    /** Record the definition an instruction carries. */
    private void recordDefinition(TacInstruction ins) {
        TacOperand.TacVar target = targetOf(ins);
        if (target == null) return;
        String key = key(target);
        if (defs.putIfAbsent(key, ins) != null) {
            // Two definitions of the same SSA name: the name does not
            // identify one value, so nothing about it is known.
            ambiguous.add(key);
        }
        if (ins instanceof TacInstruction.Call call) {
            Long bytes = allocationBytes(call);
            if (bytes != null && bytes > 0) {
                allocBytes.put(key, bytes);
            }
        }
    }

    /** The variable an instruction defines, or null. */
    private static TacOperand.TacVar targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) {
            return asVar(a.target());
        }
        if (ins instanceof TacInstruction.Cast c) {
            return asVar(c.target());
        }
        if (ins instanceof TacInstruction.Call call) {
            return asVar(call.target());
        }
        if (ins instanceof TacInstruction.Alloc a) {
            return asVar(a.target());
        }
        if (ins instanceof TacInstruction.Alloca a) {
            return asVar(a.target());
        }
        if (ins instanceof TacInstruction.Phi p) {
            return asVar(p.target());
        }
        if (ins instanceof TacInstruction.Load l) {
            return asVar(l.target());
        }
        if (ins instanceof TacInstruction.GetElementPtr g) {
            return asVar(g.target());
        }
        return null;
    }

    private static TacOperand.TacVar asVar(TacOperand op) {
        return op instanceof TacOperand.TacVar v ? v : null;
    }

    /**
     * The size of the allocation a pointer points at.
     *
     * <p>The chain is followed from the pointer back to the allocator:
     * an assignment or a cast hands the pointer on, a phi means the
     * pointer has several possible values, and a call is the
     * allocation itself.</p>
     */
    private Size sizeOf(TacOperand.TacVar v, Set<String> visited) {
        String key = key(v);
        if (ambiguous.contains(key)) return Size.NONE;
        if (!visited.add(key)) return Size.NONE;
        TacInstruction def = defs.get(key);
        if (def == null) return Size.NONE;
        if (def instanceof TacInstruction.Assign a) {
            if (SafeVarAnalysis.isNullConstant(fn, a.source())) return Size.NULL;
            return (a.source() instanceof TacOperand.TacVar src)
                    ? sizeOf(src, visited) : Size.NONE;
        }
        if (def instanceof TacInstruction.Cast c) {
            if (SafeVarAnalysis.isNullConstant(fn, c.source())) return Size.NULL;
            return (c.source() instanceof TacOperand.TacVar src)
                    ? sizeOf(src, visited) : Size.NONE;
        }
        if (def instanceof TacInstruction.Phi p) {
            // The place may be any of the incoming values.  A NULL
            // alternative is not a BUFFER - writing into it is a null
            // dereference, not an overflow - so it does not take part
            // in the question.  Every other alternative has to have a
            // size, and the place is as small as the SMALLEST of
            // them: the copy overflows when it does not fit the
            // smallest buffer the place may be.
            long smallest = -1;
            boolean any = false;
            for (TacInstruction.Phi.Incoming in : p.incoming()) {
                if (!(in.source() instanceof TacOperand.TacVar src)) return Size.NONE;
                Size size = sizeOf(src, new HashSet<>(visited));
                if (size.nullPointer()) continue;
                if (size.bytes() <= 0) return Size.NONE;
                if (!any || size.bytes() < smallest) {
                    smallest = size.bytes();
                    any = true;
                }
            }
            return any ? new Size(smallest, false) : Size.NONE;
        }
        if (def instanceof TacInstruction.Call) {
            Long bytes = allocBytes.get(key);
            return (bytes != null && bytes > 0) ? new Size(bytes, false) : Size.NONE;
        }
        if (def instanceof TacInstruction.Alloca a) {
            int sz = staticBytes(a.allocatedType());
            return sz > 0 ? new Size(sz, false) : Size.NONE;
        }
        if (def instanceof TacInstruction.Alloc a) {
            Long sz = BufferSizeComputer.parseAllocTypeNameSize(a.typeName());
            return (sz != null && sz > 0) ? new Size(sz, false) : Size.NONE;
        }
        return Size.NONE;
    }

    /**
     * What a definition chain says about a value: how many bytes the
     * buffer holds, or that the value is the null pointer.
     */
    private record Size(long bytes, boolean nullPointer) {

        /** Nothing is known about the value. */
        static final Size NONE = new Size(UNKNOWN, false);

        /** The value is the null pointer - not a buffer at all. */
        static final Size NULL = new Size(UNKNOWN, true);
    }

    /**
     * The size of the allocation a call made, or null.
     *
     * <p>The allocator list and the size argument are the ones
     * {@link BufferSizeComputer} uses, so the two readers agree on
     * which calls allocate and how big they are.</p>
     */
    private static Long allocationBytes(TacInstruction.Call call) {
        String name = CalleeTargets.operandName(call.function());
        if (name == null) return null;
        return BufferSizeComputer.allocatorSizeFromCall(name, call.arguments());
    }

    /** The SSA-exact key of a variable: {@code name#version}. */
    private static String key(TacOperand.TacVar v) {
        return v.name() + "#" + v.version();
    }
}
