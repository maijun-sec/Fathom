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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.ElementSizes;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressCells;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Per-function summary of stack-allocated buffer sizes.
 *
 * <p>Because the TAC builder runs a {@code Mem2Reg} pass that
 * promotes {@code Alloca -> Load -> Store} to direct SSA and
 * <b>removes the {@code Alloca} instruction</b>, the v1 method
 * of collecting alloca targets no longer works — the IR for
 * {@code int arr[10]; arr[100] = 1;} is just a
 * {@code GetElementPtr} and a {@code Store}, with no Alloca
 * whose size we can read.</p>
 *
 * <p>This summary directly reads the <b>type carried on the
 * {@code TacVar}</b> to recover the size. The TAC builder
 * preserves the source-level type on every
 * {@code TacOperand.TacVar} it emits, so even after Mem2Reg
 * strips the Alloca, {@code arr_0} still carries the type
 * {@code int[10]}.</p>
 *
 * <p>For load/store through a propagated pointer
 * ({@code p = arr; *p}), we walk a single Assign hop to
 * recover the underlying array type.</p>
 */
final class BufferSizeResolver {

    /** {@code TacVar.name → array length} from Alloc / Assign LHS
     *  type. R412 REVERTED (2026-08-09): the ssaKey
     *  fix was applied consistently (every put/get site
     *  via the {@link #ssaKey} helper) but the CWE-126
     *  baseline regressed by -106 TP, matching the R398
     *  v2 result exactly. The regression source is the
     *  multi-hop walk
     *  {@code data_1 → dataBadBuffer_0 → cast_0 → call_0}
     *  — the put sites correctly record
     *  {@code sizesByName["call_0"] = 50} but the
     *  intermediate vars in the chain (dataBadBuffer_0,
     *  cast_0) are NEVER in sizesByName (only their
     *  assigns are tracked via pointsToByName), so the
     *  ssaKey change doesn't help the GOOD case where
     *  dataGoodBuffer_0 should resolve to 100. The
     *  regression on the BAD case (-104 TP in
     *  char_alloca_) is unexplained by synthetic tests.
     *  Reverted to bare-name key pending the cast
     *  source-size walker being taught to handle the
     *  data_1 chain. */
    private final Map<String, Long> sizesByName = new LinkedHashMap<>();

    /** {@code name#version → size}: the EXACT-SSA counterpart of
     *  {@link #sizesByName}.
     *
     *  <p>R615 (2026-11-17): {@link #sizesByName} is keyed by the
     *  BARE variable name, so two allocations of the same "shape"
     *  inside one function collide. The Juliet CWE805 struct
     *  family is the canonical example:
     *  <pre>
     *    struct S *bad  = (struct S *)ALLOCA(50 * sizeof(struct S));
     *    struct S *good = (struct S *)ALLOCA(100 * sizeof(struct S));
     *  </pre>
     *  The two ALLOCA call results are {@code call#0} (400 bytes)
     *  and {@code call#1} (800 bytes); the bare-name table keeps
     *  only the FIRST writer, so every def-use chain that walks
     *  through {@code call} resolved to 400 bytes — i.e. the
     *  "good" buffer was measured as if it were the "bad" one.
     *  This map keeps the per-SSA value so the chain walk can
     *  resolve the exact allocation.</p>
     *
     *  <p>Deliberately ADDITIVE: {@link #sizesByName} keeps its
     *  historical "first writer wins" semantics for every
     *  pre-existing lookup, and only the NEW chain lookups consult
     *  this map. That keeps the blast radius of the change to the
     *  def-use chain walk instead of the whole table.</p> */
    private final Map<String, Long> sizesBySsa = new LinkedHashMap<>();

    /** {@code TacVar.name → "this pointer points to an array of
     *  length N"} (single-hop Assign-chain recovery). R412
     *  REVERTED: same reason as {@link #sizesByName}. */
    private final Map<String, Long> pointsToByName = new LinkedHashMap<>();

    /** R52: per-name unit tag. {@code BYTES} for call-allocated
     *  alloca/malloc results (the size argument is the byte
     *  count). {@code ELEMENTS} for declared arrays and Alloca
     *  of array type. The OOB checker uses this tag to decide
     *  whether the bound needs to be divided by the pointee's
     *  element size before comparing to a {@code data[i]}
     *  element-index. Without the tag, the CWE805_wchar_t
     *  declared-array family was wrongly divided by 4 (the
     *  wchar_t size) and over-fired on the GOOD case.
     *  R412 REVERTED: keyed by bare name, same as
     *  {@link #sizesByName}. */
    public enum Unit { BYTES, ELEMENTS, UNKNOWN }
    private final Map<String, Unit> unitsByName = new LinkedHashMap<>();

    /** R301: {@code name -> size in bytes}. The size tables above carry
     *  a <em>unit</em> as well as a number - a declared array is counted
     *  in elements, a heap buffer in bytes - and converting needs the
     *  element size, which an <em>address</em> does not carry: the
     *  address of a variable names it, and nothing else.  So the byte
     *  size is recorded next to the number, at the place that knows the
     *  type. */
    private final Map<String, Long> bytesByName = new LinkedHashMap<>();

    /** R445: {@code name#version → byte size}: the EXACT-SSA counterpart
     *  of {@link #bytesByName}.
     *
     *  <p>Why the byte size needs its own exact table: the byte size is
     *  what a caller asks about when it hands over the ADDRESS of one of
     *  its pointers - an address carries a name and nothing else, so the
     *  answer has to be found by name.  But the NAME tables are keyed by
     *  the bare name, and a bare name does not say WHICH value it is: a
     *  function with two allocations of the same shape has two values
     *  called {@code call}, and the first writer wins.  This table keeps
     *  the byte size per SSA value, so the reader that knows the value
     *  gets that value's own size.</p>
     *
     *  <p>Deliberately ADDITIVE: {@link #bytesByName} keeps its historical
     *  semantics for every pre-existing lookup, and only the NEW
     *  lookups - the ones that follow a cast - consult this table.</p> */
    private final Map<String, Long> bytesBySsa = new LinkedHashMap<>();

    /** Conservative default when we can't pin down a real
     *  bound. 1 MiB &gt;&gt; any sane stack array. */
    static final long UNKNOWN_BOUND = 1L << 20;

    /** Owning function. Stored so {@link #castSourceSize} and
     *  the second-pass TypeVar walk can resolve Cast
     *  defs without the caller having to thread fn through
     *  every public API. */
    private final TacFunction ownerFn;

    /** R617 (2026-11-17): the address-of cell model for
     *  {@link #ownerFn} — see {@link AddressCells}. Built lazily
     *  because most functions never take an address, and the model
     *  scans every instruction of the function. */
    private AddressCells cells;

    /** The address-of cell model for this function (built on first
     *  use). */
    private AddressCells cells() {
        if (cells == null) {
            cells = AddressCells.of(ownerFn);
        }
        return cells;
    }

    /** R431: the capacities of the program's file-scope pointers - the
     *  table that lets a capacity established in ANOTHER function travel.
     *  Null when the caller did not provide one, and then the resolver
     *  knows only what its own function says. */
    private GlobalBufferCapacities globalCapacities;

    /**
     * R431: hand this resolver the program-level capacities.
     *
     * <p>The resolver reads the body of ONE function, so a buffer that was
     * allocated elsewhere - behind a file-scope pointer - has no size here.
     * The table is the way that size travels.</p>
     *
     * @param capacities the capacities, or null to travel with nothing
     */
    void setGlobalCapacities(GlobalBufferCapacities capacities) {
        this.globalCapacities = capacities;
    }

    /** R436: the capacities of the buffers the program's functions RETURN -
     *  the table that lets a capacity established in ANOTHER function travel
     *  back to the caller.  Null when the caller did not provide one, and
     *  then the resolver knows only what its own function says. */
    private ReturnedBufferSizes returnedSizes;

    /**
     * R436: hand this resolver the program-level returned buffers.
     *
     * <p>The resolver reads the body of ONE function, so a buffer that was
     * made in another function and handed back through a return value has no
     * size here.  The table is the way that size travels.</p>
     *
     * @param sizes the capacities, or null to travel with nothing
     */
    void setReturnedSizes(ReturnedBufferSizes sizes) {
        this.returnedSizes = sizes;
    }

    /** R443: the capacities of the buffers the program's functions hand
     *  back through a REFERENCE parameter - the table that lets a capacity
     *  established in ANOTHER function travel to the caller that receives
     *  the buffer.  Null when the caller did not provide one, and then the
     *  resolver knows only what its own function says. */
    private ReferencedBufferSizes referencedSizes;

    /**
     * R443: hand this resolver the program-level referenced buffers.
     *
     * <p>The resolver reads the body of ONE function, so a buffer that a
     * callee made and handed back through a reference parameter has no size
     * here.  The table is the way that size travels.</p>
     *
     * @param sizes the capacities, or null to travel with nothing
     */
    void setReferencedSizes(ReferencedBufferSizes sizes) {
        this.referencedSizes = sizes;
    }

    /** R443: the position of every instruction of the function, in program
     *  order.  The order is what tells a write that happens BEFORE the use
     *  from one that happens after it. */
    private java.util.IdentityHashMap<TacInstruction, Integer> positions;

    /** The positions of the function's instructions, built on first use. */
    private java.util.IdentityHashMap<TacInstruction, Integer> positions() {
        if (positions == null) {
            positions = new java.util.IdentityHashMap<>();
            if (ownerFn != null) {
                int index = 0;
                for (TacBasicBlock block : ownerFn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        positions.put(ins, index++);
                    }
                }
            }
        }
        return positions;
    }

    /**
     * R443: the capacity of the buffer a CALLEE handed back through a
     * reference parameter, when this variable IS the variable it was
     * handed.
     *
     * <p>The shape is a variable that is passed to a callee whose formal
     * parameter at that position is a reference: after the call the
     * variable holds the buffer the callee made.  The argument is matched
     * by the EXACT SSA name, so the answer belongs to this value and not to
     * some other value that happens to carry the same base name.</p>
     *
     * <p>The call has to happen BEFORE the use: a call that comes after the
     * use has not written anything into the variable yet.  The order is
     * read from the instruction positions of the function; a use whose
     * position is not known accepts any call.</p>
     *
     * @param v  the variable to read
     * @param at the instruction the question is asked at, or null
     * @return the capacity in bytes, or null when the program does not say
     */
    private Long referencedCapacityBytes(TacOperand.TacVar v, TacInstruction at) {
        if (ownerFn == null || referencedSizes == null || v == null) {
            return null;
        }
        Integer atIndex = at == null ? null : positions().get(at);
        Long tightest = null;
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (atIndex != null) {
                    Integer callIndex = positions().get(ins);
                    if (callIndex == null || callIndex >= atIndex) continue;
                }
                String name = CalleeTargets.operandName(c.function());
                if (name == null) continue;
                java.util.List<TacOperand> args = c.arguments();
                for (int i = 0; i < args.size(); i++) {
                    if (!(args.get(i) instanceof TacOperand.TacVar av)) continue;
                    if (!av.toString().equals(v.toString())) continue;
                    Long capacity = referencedSizes.bytesOf(name, i);
                    if (capacity == null || capacity <= 0) continue;
                    tightest = tightest == null ? capacity
                            : Math.min(tightest, capacity);
                }
            }
        }
        return tightest;
    }

    /**
     * R436: the capacity of the buffer a CALL handed back, in bytes.
     *
     * <p>The shape is a variable whose value is the result of a call:
     * {@code char *p = pick();}.  The call's target is found by the EXACT
     * SSA name, so the answer belongs to this value and not to some other
     * value that happens to carry the same base name.</p>
     *
     * <p>The value may be the call's result itself, or a copy of it - the
     * walk follows a bounded number of assignments, so a chain of copies
     * does not hide the call.</p>
     *
     * @param v the variable to read
     * @return the capacity in bytes, or null when the program does not say
     */
    private Long returnedCapacityBytes(TacOperand.TacVar v) {
        if (ownerFn == null || returnedSizes == null || v == null) {
            return null;
        }
        TacInstruction.Call call = callBehind(ownerFn, v);
        if (call == null) return null;
        String name = CalleeTargets.operandName(call.function());
        if (name == null) return null;
        return returnedSizes.bytesOf(name);
    }

    /** R436: how many assignments the walk behind a value follows. */
    private static final int MAX_RETURN_HOPS = 4;

    /**
     * R436: the call whose result a value carries.
     *
     * @param fn the function the value lives in
     * @param v  the value
     * @return the call, or null when the value does not come from one
     */
    private static TacInstruction.Call callBehind(TacFunction fn,
                                                  TacOperand.TacVar v) {
        TacOperand.TacVar current = v;
        for (int hop = 0; hop < MAX_RETURN_HOPS; hop++) {
            TacInstruction.Call call = callDefining(fn, current);
            if (call != null) return call;
            TacOperand.TacVar next = assignSourceOf(fn, current);
            if (next == null) return null;
            current = next;
        }
        return null;
    }

    /** R436: the call whose result is this value. */
    private static TacInstruction.Call callDefining(TacFunction fn,
                                                    TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (!(c.target() instanceof TacOperand.TacVar dst)) continue;
                if (dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return c;
                }
            }
        }
        return null;
    }

    /** R436: the value this one was copied from. */
    private static TacOperand.TacVar assignSourceOf(TacFunction fn,
                                                     TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Assign a)) continue;
                if (!(a.target() instanceof TacOperand.TacVar dst)) continue;
                if (!dst.name().equals(v.name())
                        || dst.version() != v.version()) {
                    continue;
                }
                if (a.source() instanceof TacOperand.TacVar src) return src;
                return null;
            }
        }
        return null;
    }

    /**
     * R431: the capacity of the buffer behind a file-scope pointer, when
     * this variable IS such a pointer.
     *
     * <p>The shape is a variable whose definition reads a file-scope
     * variable: {@code char *d = global;}.  The definition is looked up by
     * the EXACT SSA name, so the answer belongs to this value and not to
     * some other value that happens to carry the same base name.</p>
     *
     * @param v the variable to read
     * @return the capacity in bytes, or null when the program does not say
     */
    private Long globalCapacityBytes(TacOperand.TacVar v) {
        if (ownerFn == null || globalCapacities == null || v == null) {
            return null;
        }
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Assign asg)) continue;
                if (!(asg.target() instanceof TacOperand.TacVar dst)) continue;
                if (!dst.name().equals(v.name())
                        || dst.version() != v.version()) {
                    continue;
                }
                if (!(asg.source() instanceof TacOperand.TacVar src)) {
                    return null;
                }
                String gname = ownerFn.globalRefOf(src);
                if (gname == null) return null;
                return globalCapacities.bytesOf(ownerFn.name(), gname);
            }
        }
        return null;
    }

    private BufferSizeResolver(TacFunction ownerFn) {
        this.ownerFn = ownerFn;
    }

    /** Build the summary for a function. v1.1: walk all TacVars
     *  in the function and pull their types (which the TAC
     *  builder preserves through mem2reg). */
    static BufferSizeResolver forFunction(TacFunction fn) {
        BufferSizeResolver s = new BufferSizeResolver(fn);
        // First pass: Alloca sizes + Assign-chain propagation +
        // R9.5: track malloc/calloc/realloc family call results as
        // arrays of size = the first arg's constant value (when
        // known). This lifts CWE-122/CWE-789 heap-buffer-overflow
        // and uncontrolled-alloc recall: `p = malloc(10); p[100]`
        // now knows p has size 10.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    Long len = arrayLength(a.allocatedType());
                    if (len != null) {
                        s.sizesByName.putIfAbsent(a.target().name(), len);
                        s.sizesBySsa.putIfAbsent(ssaKey(a.target()), len);
                        s.unitsByName.putIfAbsent(a.target().name(),
                                a.allocatedType() instanceof TacType.Array
                                        ? Unit.ELEMENTS
                                        : Unit.BYTES);
                        // R301: the byte size, for the callers that ask
                        // about an address rather than an operand.
                        Long bytes = a.allocatedType() instanceof TacType.Array
                                ? len * Math.max(1, elementByteSize(a.allocatedType()))
                                : len;
                        s.bytesByName.putIfAbsent(a.target().name(), bytes);
                        // R445: the same byte size, under the EXACT key -
                        // the table that can follow a cast.
                        s.bytesBySsa.putIfAbsent(ssaKey(a.target()), bytes);
                    }
                }
                // R-NEW-3.1: track the alloca() / ALLOCA() library
                // call. The IR builder emits `call_N = alloca(N)` for
                // `char * p = (char *)ALLOCA(N);` and the C-side
                // semantic is "p points to a buffer of N bytes". Without
                // this, the OOB checker sees `p` as char* (no array
                // type) and bails to UNKNOWN, which silently drops every
                // CWE-121/122/806 case whose source is `char * p = (char
                // *)ALLOCA(100); ... memcpy(dest, p, 99);`.
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar dst
                        && !call.arguments().isEmpty()
                        && isAllocaCallee(call.function())) {
                    Long size = asConstValueInFn(call.arguments().get(0), fn);
                    if (size != null && size > 0) {
                        s.sizesByName.putIfAbsent(dst.name(), size);
                        s.sizesBySsa.putIfAbsent(ssaKey(dst), size);
                        s.unitsByName.putIfAbsent(dst.name(), Unit.BYTES);
                        s.bytesByName.putIfAbsent(dst.name(), size);
                        // R445: the same byte size under the EXACT key -
                        // the table that can follow a cast.
                        s.bytesBySsa.putIfAbsent(ssaKey(dst), size);
                    }
                }
                // R445: a cast does not make a new object.  In
                //   `data = (char *)malloc(10);`
                // the variable the cast defines names the SAME memory as
                // the value it casts, so the buffer the cast carries is the
                // buffer the allocation made.  The NAME tables cannot say
                // that on their own: they are keyed by the bare name, so a
                // function with two casts cannot say WHICH cast it is
                // talking about - and the cast's own name is not in them
                // anyway.  The EXACT-SSA table can: the cast's source is a
                // concrete value, and the allocation that made it is
                // recorded under that value's own key.
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar dst
                        && ca.source() instanceof TacOperand.TacVar src) {
                    Long count = s.sizesBySsa.get(ssaKey(src));
                    if (count != null) {
                        s.sizesBySsa.putIfAbsent(ssaKey(dst), count);
                    }
                    Long bytes = s.bytesBySsa.get(ssaKey(src));
                    if (bytes != null) {
                        s.bytesBySsa.putIfAbsent(ssaKey(dst), bytes);
                    }
                }
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && asg.source() instanceof TacOperand.TacVar src) {
                    Long srcLen = s.sizesByName.get(src.name());
                    Long srcBytes = s.bytesByName.get(src.name());
                    if (srcLen == null) {
                        srcLen = arrayLength(src.type());
                        if (srcLen != null) {
                            // R301: a declared array is counted in
                            // elements, so the byte size needs the
                            // element size - which the type carries.
                            // R435: for the C++ `new T[N]` shape the
                            // type is a POINTER to the array, and one
                            // element of that buffer is one T - not
                            // the whole array.  The reader that knows
                            // the difference is elementSizeOfBuffer.
                            int esz = elementSizeOfBuffer(src.type());
                            if (esz > 0) srcBytes = srcLen * esz;
                        }
                    } else if (srcBytes == null) {
                        Unit su = s.unitsByName.get(src.name());
                        if (su == Unit.BYTES) srcBytes = srcLen;
                    }
                    // R445: the byte size may live BEHIND A CAST.  The name
                    // tables stop at the cast - the cast's own name is not
                    // in them - so the table has no bound for the variable
                    // the cast defines, and the CALLER that handed over the
                    // address of that variable sees no capacity at all.
                    // The exact-SSA table knows, because it says which cast
                    // it is.
                    //
                    // ★ Two limits, both learned from the census:
                    //
                    // (1) It is asked ONLY when the name tables know
                    //     NOTHING (no count and no byte size).  Otherwise
                    //     it would change what the pre-existing paths say.
                    //
                    // (2) It writes the BYTE table only - NOT
                    //     `pointsToByName`.  That table is keyed by the
                    //     bare name and is "LAST writer wins", so one
                    //     branch's value would overwrite the other, and
                    //     the PHI machinery - which takes the SMALLEST of
                    //     the branches - would never be asked.  The Juliet
                    //     `_12` flow (two allocations, ten bytes in one
                    //     branch and forty in the other) LOST a true
                    //     positive to that.
                    if (srcLen == null && srcBytes == null) {
                        Long throughBytes = s.bytesBySsa.get(ssaKey(src));
                        if (throughBytes != null) {
                            srcBytes = throughBytes;
                            s.bytesByName.putIfAbsent(dst.name(), throughBytes);
                        }
                    }
                    if (srcLen != null && srcLen > 1) {
                        s.pointsToByName.put(dst.name(), srcLen);
                        if (srcBytes != null) {
                            s.bytesByName.putIfAbsent(dst.name(), srcBytes);
                        }
                    }
                    // R53: unit propagation through the
                    // Assign chain. Even when srcLen is
                    // null (the source is a Pointer-typed
                    // cast from an alloca, which never
                    // contributes an arrayLength), we
                    // should still propagate the source's
                    // unit if we know it. Walk the chain
                    // to find the source's effective unit
                    // (BYTES for an alloca result, ELEMENTS
                    // for a declared array, UNKNOWN
                    // otherwise).
                    Unit srcUnit = effectiveUnitForVar(s, fn, src);
                    if (srcUnit != Unit.UNKNOWN) {
                        s.unitsByName.putIfAbsent(dst.name(), srcUnit);
                    }
                }
                // R9.5: malloc/calloc/realloc/new call-result tracking.
                // For `p = malloc(N)`, record p with size N if N is a
                // constant; otherwise fall back to the declared type
                // length (already captured by addVarSizeFromIns below).
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar dst
                        && !call.arguments().isEmpty()
                        && isAllocatorCallee(call.function())) {
                    Long size = asConstValueInFn(call.arguments().get(0), fn);
                    if (size == null && call.arguments().size() >= 2
                            && isCallocCallee(call.function())) {
                        // calloc(nmemb, size) — the requested buffer
                        // is nmemb*size. We only constant-fold when both
                        // are literals.
                        Long nmemb = asConstValueInFn(call.arguments().get(0), fn);
                        Long eltSize = asConstValueInFn(call.arguments().get(1), fn);
                        if (nmemb != null && eltSize != null) {
                            try { size = Math.multiplyExact(nmemb, eltSize); }
                            catch (ArithmeticException e) { size = null; }
                        }
                    }
                    if (size != null && size > 0) {
                        s.sizesByName.putIfAbsent(dst.name(), size);
                        s.sizesBySsa.putIfAbsent(ssaKey(dst), size);
                        s.unitsByName.putIfAbsent(dst.name(), Unit.BYTES);
                        s.bytesByName.putIfAbsent(dst.name(), size);
                        // R445: the same byte size under the EXACT key -
                        // the table that can follow a cast.
                        s.bytesBySsa.putIfAbsent(ssaKey(dst), size);
                    }
                }
            }
        }
        // Second pass: sizes from TacVar types (the v1.1 key
        // change). The TAC builder carries the declared type on
        // every var, even after mem2reg.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                addVarSizeFromIns(s, ins);
            }
        }
        return s;
    }

    /**
     * R53: resolve the effective {@link Unit} of a var by
     * walking its Assign/Cast/Call def-use chain. Returns
     * {@link Unit#UNKNOWN} when no chain member recorded a
     * unit (typically the case for declared arrays of
     * plain types, which is fine because the bound is
     * already in elements for those).
     *
     * <p>Used to propagate the BYTES unit from an
     * {@code ALLOCA(N)} call result through a chain of
     * {@code cast} / {@code assign} hops to a downstream
     * pointer-typed var. Without this propagation, the
     * OOB checker sees the var's bound in bytes but does
     * not know to convert it down to elements for
     * comparison against an array-index expression.</p>
     */
    private static Unit effectiveUnitForVar(BufferSizeResolver s,
                                             TacFunction fn,
                                             TacOperand.TacVar v) {
        return effectiveUnitForVar(s, fn, v, new java.util.HashSet<>());
    }

    /** Bounded recursion with cycle guard. */
    private static Unit effectiveUnitForVar(BufferSizeResolver s,
                                             TacFunction fn,
                                             TacOperand.TacVar v,
                                             java.util.Set<String> visited) {
        if (v == null) return Unit.UNKNOWN;
        if (!visited.add(v.name() + "#" + v.version())) return Unit.UNKNOWN;
        Unit direct = s.unitsByName.get(v.name());
        if (direct != null) return direct;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && ca.source() instanceof TacOperand.TacVar src) {
                    Unit viaCast = effectiveUnitForVar(s, fn, src, visited);
                    if (viaCast != Unit.UNKNOWN) return viaCast;
                }
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && asg.source() instanceof TacOperand.TacVar src) {
                    Unit viaAssign = effectiveUnitForVar(s, fn, src, visited);
                    if (viaAssign != Unit.UNKNOWN) return viaAssign;
                }
                // R446: a C++ REFERENCE BINDING (`int * &r = data;`) is
                // lowered as `r_0 = &data` plus a LOAD through `r_0`, and
                // that load reads the cell of the variable the reference
                // is bound to - the cell of a plain local variable holds
                // the variable's OWN value.  So the unit of the value that
                // comes out of the load is the unit of the bound
                // variable's value.
                //
                // Without this the unit was UNKNOWN, and an unknown unit
                // counts ELEMENTS (R363 v6): a ten-BYTE buffer was read as
                // ten elements, multiplied by the element size, and became
                // forty bytes - so the copy that overflowed it fitted
                // exactly and went unreported.
                if (ins instanceof TacInstruction.Load ld
                        && ld.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && ld.address() instanceof TacOperand.TacVar addr
                        && addr.type() instanceof TacType.Reference) {
                    Unit viaRef = referenceBindingUnit(s, fn, ld, visited);
                    if (viaRef != Unit.UNKNOWN) return viaRef;
                }
            }
        }
        return Unit.UNKNOWN;
    }

    /**
     * R446: the unit of the value a C++ reference binding reads.
     *
     * <p>The same channel the size travels ({@link
     * #referenceBindingSize}) - the reference names the variable it is
     * bound to, and that variable's value is what comes out of the load.
     * The size and the unit are two facets of ONE value, so they travel
     * together.</p>
     */
    private static Unit referenceBindingUnit(BufferSizeResolver s, TacFunction fn,
                                             TacInstruction.Load ld,
                                             java.util.Set<String> visited) {
        if (s == null || s.ownerFn == null) return Unit.UNKNOWN;
        AddressCells cells = s.cells();
        String object = cells.designatedObject(ld.address());
        if (object == null) return Unit.UNKNOWN;
        TacOperand.TacVar bound = cells.localCellValue(object);
        if (bound == null) return Unit.UNKNOWN;
        return effectiveUnitForVar(s, fn, bound, visited);
    }

    /** {@code name#version} key for the exact-SSA size table
     *  {@link #sizesBySsa}. */
    private static String ssaKey(TacOperand.TacVar v) {
        return v.name() + "#" + v.version();
    }

    /** True when {@code callee} is a heap allocator
     *  (malloc/calloc/realloc/operator new/strdup/...). Used by
     *  R9.5 to decide whether the call result is a fresh heap
     *  buffer whose size we should record. */
    private static boolean isAllocatorCallee(TacOperand callee) {
        if (callee instanceof TacOperand.TacConst c
                && c.value() instanceof String s) {
            return matchesAllocatorName(s);
        }
        if (callee instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int idx = n.lastIndexOf('_');
            String head = (idx > 0) ? n.substring(0, idx) : n;
            return matchesAllocatorName(head);
        }
        return false;
    }

    private static boolean matchesAllocatorName(String name) {
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        return lower.equals("malloc") || lower.equals("calloc")
                || lower.equals("realloc") || lower.equals("strdup")
                || lower.equals("strndup") || lower.equals("wcsdup")
                || lower.startsWith("operator new");
    }

    /** True when {@code callee} is the stack-allocator intrinsic
     *  {@code alloca} / {@code ALLOCA} (possibly with an SSA
     *  suffix like {@code ALLOCA_0}, {@code __builtin_alloca_2},
     *  etc.). Used by R-NEW-3.1 to record the size of the
     *  returned buffer in {@link #sizesByName}. The TAC builder
     *  emits the original source spelling of the macro / builtin
     *  and adds a {@code _<digits>} suffix to make the var name
     *  unique; we strip the suffix before comparing. */
    private static boolean isAllocaCallee(TacOperand callee) {
        if (callee instanceof TacOperand.TacConst c
                && c.value() instanceof String s) {
            return stripAllocaSuffix(s).equalsIgnoreCase("alloca")
                    || stripAllocaSuffix(s).equalsIgnoreCase("__builtin_alloca");
        }
        if (callee instanceof TacOperand.TacVar tv) {
            return stripAllocaSuffix(tv.name()).equalsIgnoreCase("alloca")
                    || stripAllocaSuffix(tv.name()).equalsIgnoreCase("__builtin_alloca");
        }
        return false;
    }

    /** Strip a trailing {@code _<digits>} SSA suffix from
     *  {@code name}. Returns {@code name} unchanged if the
     *  tail isn't a digit run. */
    private static String stripAllocaSuffix(String name) {
        int idx = name.lastIndexOf('_');
        if (idx <= 0) return name;
        String tail = name.substring(idx + 1);
        if (tail.isEmpty() || !tail.chars().allMatch(Character::isDigit)) {
            return name;
        }
        return name.substring(0, idx);
    }

    private static boolean isCallocCallee(TacOperand callee) {
        if (callee instanceof TacOperand.TacConst c
                && c.value() instanceof String s) {
            return "calloc".equals(s.toLowerCase(java.util.Locale.ROOT));
        }
        if (callee instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            String head = (idx > 0) ? tv.name().substring(0, idx) : tv.name();
            return "calloc".equals(head.toLowerCase(java.util.Locale.ROOT));
        }
        return false;
    }

    /** Resolve a numeric constant from a TacOperand: TacConst with a
     *  Number value, OR a string like "typeid" treated as 4, OR
     *  a macro like "INT_MAX_0" resolved through the same
     *  IntegerOverflowChecker macro table. Falls back to null
     *  for symbolic operands.
     *
     * <p>R-NEW-3.1: also fold a one-hop {@code BinaryOp} whose
     * two sides are themselves constant (e.g.
     * {@code ALLOCA(100*4)} where the size is lowered to a
     * BinaryOp). The fold is best-effort: if either side is
     * symbolic we return null so the caller falls back to the
     * UNKNOWN-BOUND path (which is the correct behaviour for
     * runtime-variable alloca sizes).</p>
     */
    private static Long asConstValue(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof String s) {
                if ("typeid".equals(s)) {
                    // R53: the "typeid" placeholder is what the
                    // ExpressionTranslator emits for an
                    // un-evaluable sizeof(<type-id>). Before
                    // R53, the placeholder was treated as 4L
                    // (= sizeof(int) for 32-bit) regardless
                    // of the actual operand type, which made
                    // `(int64_t *)ALLOCA(50*sizeof(int64_t))`
                    // fold to 50*4 = 200 bytes instead of
                    // 50*8 = 400 bytes. The Cwe-805 int64_t
                    // family (R52's targeted fix) silently
                    // dropped every detection. The fix is to
                    // use the placeholder's TacType.sizeBytes()
                    // when available — the ExpressionTranslator
                    // tags the placeholder with the operand's
                    // type, so for `sizeof(int64_t)` the
                    // placeholder carries Primitive(LONGLONG, 8)
                    // and we return 8L. For unknown / non-
                    // primitive types we fall back to 4L (the
                    // legacy behaviour).
                    io.github.maijunsec.fathom.tac.ir.TacType t = c.type();
                    if (t != null && t.sizeBytes() > 0) {
                        return (long) t.sizeBytes();
                    }
                    return 4L;
                }
                return resolveStdIntMacro(s);
            }
            return null;
        }
        if (op instanceof TacOperand.TacVar v) {
            // For a TacVar operand we cannot reach a
            // function-aware def-use walk from a static
            // helper, so we just return null. The
            // StringBoundTracker's asConstValue covers the
            // multi-hop case at the cost of needing a
            // StringBoundTracker handle, which the OOB
            // checker's symbolic-size path already holds.
            return null;
        }
        return null;
    }

    /** Same as {@link #asConstValue} but walks one hop through
     *  {@code BinaryOp} when the operand is a TacVar whose def
     *  is a {@code BinaryOp} with two constant sides. Lets
     *  {@code ALLOCA(100*4)} / {@code malloc(100*sizeof(char))}
     *  fold to 400, which the original (no-walk) asConstValue
     *  couldn't reach because the size is lowered to a BinaryOp
     *  by the TAC builder's v1 constant folder. */
    private static Long asConstValueInFn(TacOperand op, TacFunction fn) {
        Long direct = asConstValue(op);
        if (direct != null) return direct;
        if (op instanceof TacOperand.TacVar v) {
            TacInstruction def = findAssignLikeDef(fn, v);
            if (def instanceof TacInstruction.BinaryOp bo) {
                Long l = asConstValue(bo.left());
                Long r = asConstValue(bo.right());
                if (l == null || r == null) return null;
                try {
                    return switch (bo.op()) {
                        case PLUS  -> Math.addExact(l, r);
                        case MINUS -> Math.subtractExact(l, r);
                        case MULT  -> Math.multiplyExact(l, r);
                        case DIV   -> (r == 0) ? null : l / r;
                        case MOD   -> (r == 0) ? null : l % r;
                        case SHL   -> (r >= 64) ? null : l << r;
                        case SHR   -> (r >= 64) ? null : l >>> r;
                        case BITAND -> l & r;
                        case BITOR  -> l | r;
                        case BITXOR -> l ^ r;
                        default   -> null;
                    };
                } catch (ArithmeticException e) {
                    return null;
                }
            }
            if (def instanceof TacInstruction.Cast ca) {
                return asConstValueInFn(ca.source(), fn);
            }
            if (def instanceof TacInstruction.Assign asg) {
                return asConstValueInFn(asg.source(), fn);
            }
        }
        return null;
    }

    /** Look up the single def of {@code v} in {@code fn}.
     *  Recognises Assign, Cast and BinaryOp so the multi-hop
     *  constant folder above can fold
     *  {@code `alloca(100*4)`} without the engine having to
     *  bring the full StringBoundTracker into scope. */
    private static TacInstruction findAssignLikeDef(TacFunction fn,
                                                    TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = null;
                if (ins instanceof TacInstruction.Assign asg) target = asg.target() instanceof TacOperand.TacVar t ? t : null;
                else if (ins instanceof TacInstruction.Cast ca) target = ca.target() instanceof TacOperand.TacVar t ? t : null;
                else if (ins instanceof TacInstruction.BinaryOp bo) target = bo.target() instanceof TacOperand.TacVar t ? t : null;
                if (target != null && target.name().equals(v.name())
                        && target.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }

    /** R9.5: shared macro table. Identical to the one in
     *  IntegerOverflowChecker — duplicated here to avoid a
     *  cross-module dependency. */
    private static Long resolveStdIntMacro(String s) {
        int idx = s.lastIndexOf('_');
        String head = (idx > 0) ? s.substring(0, idx) : s;
        switch (head) {
            case "INT_MAX":  return 2147483647L;
            case "INT_MIN":  return -2147483648L;
            case "UINT_MAX": return 4294967295L;
            case "SHRT_MAX": return 32767L;
            case "SHRT_MIN": return -32768L;
            case "USHRT_MAX":return 65535L;
            case "LONG_MAX": return 9223372036854775807L;
            case "LONG_MIN": return -9223372036854775808L;
            case "CHAR_MAX": return 127L;
            case "CHAR_MIN": return -128L;
            case "UCHAR_MAX":return 255L;
            case "INT8_MAX": return 127L;
            case "INT8_MIN": return -128L;
            case "INT16_MAX":return 32767L;
            case "INT16_MIN":return -32768L;
            case "INT32_MAX":return 2147483647L;
            case "INT32_MIN":return -2147483648L;
            case "INT64_MAX":return 9223372036854775807L;
            case "INT64_MIN":return -9223372036854775808L;
            case "UINT8_MAX":return 255L;
            case "UINT16_MAX":return 65535L;
            case "UINT32_MAX":return 4294967295L;
            case "UINT64_MAX":return -1L;
            default: return null;
        }
    }

    /** Cache: extract sizes from every TacVar mentioned in the
     *  function. */
    static BufferSizeResolver fromTacVars(TacFunction fn) {
        BufferSizeResolver s = new BufferSizeResolver(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                addVarSizeFromIns(s, ins);
            }
        }
        return s;
    }

    private static void addVarSizeFromIns(BufferSizeResolver s, TacInstruction ins) {
        if (ins instanceof TacInstruction.Alloca a) {
            Long len = arrayLength(a.allocatedType());
            if (len != null) s.sizesByName.putIfAbsent(a.target().name(), len);
            return;
        }
        // R453 (2026-08-10): C++ `new T[N]` lowers to an
        // `Alloc(dst, typeName, ctorArgs)` instruction where
        // R453 tags `dst` with `Pointer(Array(T, N))`. Read the
        // size from the dst's type and record it in
        // `sizesByName` so the OOB checker can compare
        // downstream array-index expressions against the
        // C++ `new[]` buffer's size. Without this, the
        // BufferSizeResolver only saw malloc/calloc calls, and
        // the CWE-122 cpp_dest_* family (strcat/strcpy into
        // `new char[50]`) had no bound recorded.
        if (ins instanceof TacInstruction.Alloc ac
                && ac.target() instanceof TacOperand.TacVar acDst) {
            Long len = arrayLength(acDst.type());
            if (len != null) {
                s.sizesByName.putIfAbsent(acDst.name(), len);
                s.sizesBySsa.putIfAbsent(ssaKey(acDst), len);
                // R435: `new T[N]` counts ELEMENTS - a hundred wide
                // characters are four hundred bytes.  Tagging the count
                // BYTES made a wide `new[]` buffer a quarter of its size,
                // and a copy that fitted it was reported as an overflow.
                // A size that is already a byte count (a struct, a union)
                // stays in bytes.
                boolean counted = acDst.type() instanceof TacType.Array
                        || (acDst.type() instanceof TacType.Pointer p
                                && p.pointee() instanceof TacType.Array);
                s.unitsByName.putIfAbsent(acDst.name(),
                        counted ? Unit.ELEMENTS : Unit.BYTES);
                // R435: the byte size of the allocation, for the callers
                // that ask about a PLACE and not about a count.
                long esz = Math.max(1, elementSizeOfBuffer(acDst.type()));
                s.bytesByName.putIfAbsent(acDst.name(), len * esz);
                // R445: the same byte size under the EXACT key - the table
                // that can follow a cast.
                s.bytesBySsa.putIfAbsent(ssaKey(acDst), len * esz);
            }
            return;
        }
        if (ins instanceof TacInstruction.Assign asg) {
            putIfArray(s, asg.target());
            putIfArray(s, asg.source());
            return;
        }
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            // gep base is always an array/pointer; the result is
            // typically an element pointer. Both can carry sizes.
            putIfArray(s, gep.base());
            return;
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            putIfArray(s, al.base());
            return;
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            putIfArray(s, as.base());
            return;
        }
        if (ins instanceof TacInstruction.Load ld) {
            putIfArray(s, ld.address());
            return;
        }
        if (ins instanceof TacInstruction.Store st) {
            putIfArray(s, st.address());
            return;
        }
    }

    private static void putIfArray(BufferSizeResolver s, TacOperand op) {
        if (op instanceof TacOperand.TacVar v) {
            Long len = arrayLength(v.type());
            if (len != null && len > 1) {
                s.sizesByName.putIfAbsent(v.name(), len);
            }
        }
    }

    /** Length of a {@link TacType.Array}, or null for
     *  non-array types. R9.3: for {@link TacType.Struct} and
     *  {@link TacType.Union}, return the size-bytes field (the
     *  whole-object size) so the OOB checker has a real bound for
     *  struct-local arrays (e.g. CWE-121's
     *  {@code charVoid structCharVoid; memcpy(structCharVoid.charFirst,
     *  src, sizeof(structCharVoid));} — the whole struct is
     *  32 bytes, charFirst is the first 16). Returns null only
     *  for sizes that genuinely cannot be resolved at parse time
     *  (void, function, opaque pointer). */
    /** R453 (2026-08-10): test-only accessor. Same as the
     *  private {@link #arrayLength} but exposed for diagnostic
     *  tests (R453Cwe122CppDestDiagnosticTest). Package-private
     *  so test code in the same package can call it. */
    static Long arrayLengthPublic(TacType t) { return arrayLength(t); }

    /** R453 (2026-08-10): test-only helper. Builds a summary
     *  for {@code fn} and looks up the size of {@code v}. Used
     *  by R453Cwe122CppDestDiagnosticTest to confirm the IR
     *  type propagation works end-to-end. */
    static Long sizeOfPublicForDebug(TacOperand.TacVar v, TacFunction fn) {
        BufferSizeResolver s = forFunction(fn);
        long r = s.sizeOf(v);
        if (r == UNKNOWN_BOUND) return null;
        return r;
    }

    private static Long arrayLength(TacType t) {
        if (t == null) return null;
        if (t instanceof TacType.Array arr) {
            // R460-46 (2026-08-17): treat a
            // zero-length array as unknown bound.
            // The TAC builder does not preprocess
            // `#define` macros, so an array
            // declared as `char buf[CHAR_ARRAY_SIZE]`
            // (where CHAR_ARRAY_SIZE =
            // `3 * sizeof(data) + 2`) is lowered
            // to `Array(CHAR, 0)`. The pre-R460-46
            // clamp `Math.max(1, 0) = 1` reported
            // the bound as 1 byte, which made the
            // OOB checker fire on every
            // `inputBuffer[recvResult]` access in
            // the CWE-121 s01 connect_socket
            // goodB2G function (a known in-bounds
            // access, because recv is bounded by
            // `CHAR_ARRAY_SIZE - 1`). Returning
            // null propagates as UNKNOWN_BOUND
            // (1 MiB) through the OOB checker,
            // which correctly skips the bound
            // check (no `idx >= 1 MiB` witness for
            // any recv/read result). Real C `int[0]`
            // zero-length arrays (a GCC extension)
            // are also handled conservatively:
            // they get UNKNOWN_BOUND and any access
            // is treated as potentially in-bounds.
            // This is sound because the OOB
            // checker's UNKNOWN_BOUND path is a
            // pass-through (the Z3 query becomes
            // `idx >= 1 MiB` which is UNSAT for
            // any bounded recv result).
            long len = arr.length();
            if (len <= 0) return null;
            return len;
        }
        if (t instanceof TacType.Pointer p) {
            // R615 (2026-11-17): a pointer's pointee size is an
            // ELEMENT size, not a BUFFER size. Dereferencing a
            // pointer-to-struct / pointer-to-union here made
            // `arrayLength` answer "sizeof(the struct)" for a
            // pointer that actually points at the FIRST element
            // of an N-element heap array.
            //
            // The damage: for
            //   struct S *p = (struct S *)malloc(100 * sizeof(struct S));
            //   for (i = 0; i < 100; i++) p[i].f = 1;
            // `putIfArray` recorded `sizesByName["p"] = 8` (the
            // struct's size) from the POINTER type. `sizeOfInternal`
            // consults `sizesByName` BEFORE the malloc -> cast ->
            // assign chain, so the authoritative 800-byte allocation
            // size was shadowed by the bogus 8. The OOB checker then
            // divided 8 bytes by the 8-byte element size and got a
            // bound of ONE element, so every `p[i]` with i >= 1 was
            // reported as a CWE-121 overflow. That produced the 356
            // false positives on the Juliet CWE-416 `malloc_free_struct_*`
            // corpus (272 of them on Juliet GOOD functions, i.e. code
            // that is provably in bounds).
            //
            // Only an ARRAY pointee carries a real element count
            // (`Pointer(Array(T,N))` is the C++ `new T[N]` shape the
            // R453 fix relies on), so that is the only case we keep
            // dereferencing. A pointer to a single struct/union still
            // resolves through the assign/gep chain to the declared
            // object's own size.
            if (p.pointee() instanceof TacType.Array) {
                return arrayLength(p.pointee());
            }
            return null;
        }
        if (t instanceof TacType.Struct s && s.sizeBytes() > 0) {
            return (long) s.sizeBytes();
        }
        if (t instanceof TacType.Union u && u.sizeBytes() > 0) {
            return (long) u.sizeBytes();
        }
        return null;
    }

    /** Best-effort size of the array that {@code base} indexes
     *  into. Returns {@link #UNKNOWN_BOUND} when we can't pin
     *  down the source. */
    long sizeOf(TacOperand base) {
        if (!(base instanceof TacOperand.TacVar v)) return UNKNOWN_BOUND;
        // Cycle guard: same var looked up twice would be
        // an infinite chain (e.g. `a = b; b = a;`). The
        // engine never produces real cycles but the
        // cost of the check is one O(1) set op.
        return sizeOfInternal(v, new java.util.HashSet<>());
    }

    /** R52: like {@link #sizeOf} but also returns the size
     *  unit (BYTES for call-allocated alloca/malloc, ELEMENTS
     *  for declared arrays). The OOB checker uses the unit
     *  to decide whether the bound needs to be divided by
     *  the pointee's element size before comparing to an
     *  array-access element-index. */
    public SizeResult sizeOfWithUnit(TacOperand base) {
        return sizeOfWithUnit(base, null);
    }

    /**
     * R443: like {@link #sizeOfWithUnit(TacOperand)}, but the question
     * carries the instruction it is asked at.
     *
     * <p>The position matters for the channel that lets a capacity travel
     * from another function: a callee that hands a buffer back through a
     * reference parameter has to have done so BEFORE the use - a call
     * that comes after the use has written nothing yet.</p>
     *
     * @param base the buffer to measure
     * @param at   the instruction the question is asked at, or null when
     *             the caller does not know it
     * @return the size and its unit
     */
    public SizeResult sizeOfWithUnit(TacOperand base, TacInstruction at) {
        if (!(base instanceof TacOperand.TacVar v)) {
            return new SizeResult(UNKNOWN_BOUND, Unit.UNKNOWN);
        }
        long size = sizeOfInternal(v, new java.util.HashSet<>());
        // R431: the capacity may have been established in ANOTHER function
        // and travelled here through a file-scope pointer.  This is a
        // FALLBACK: it is asked only when the function itself says
        // nothing, so it can turn an unknown into a number and can never
        // overrule a number the function already knows.
        if (size == UNKNOWN_BOUND) {
            Long bytes = globalCapacityBytes(v);
            if (bytes != null && bytes > 0) {
                // The table answers in BYTES, and a capacity is read as an
                // element count - so the element size of the pointer turns
                // one into the other.  A pointer whose element size the
                // program does not say keeps its unknown.
                int esz = elementSizeOfBuffer(v.type());
                if (esz > 0) {
                    return new SizeResult(bytes / esz, Unit.ELEMENTS);
                }
            }
        }
        // R436: the capacity may have been established in ANOTHER function
        // and travelled back here through a RETURN VALUE.  This is a
        // FALLBACK as well: it is asked only when the function itself says
        // nothing, so it can turn an unknown into a number and can never
        // overrule a number the function already knows.
        if (size == UNKNOWN_BOUND) {
            Long bytes = returnedCapacityBytes(v);
            if (bytes != null && bytes > 0) {
                // The table answers in BYTES and the index is an ELEMENT
                // count, so the element size turns one into the other.  A
                // pointer whose element size the program does not say is
                // counted as one byte per element - the reading that makes
                // the bound LARGER, so a defect is hidden rather than
                // invented.
                int esz = elementSizeOfBuffer(v.type());
                if (esz > 0) {
                    return new SizeResult(bytes / esz, Unit.ELEMENTS);
                }
            }
        }
        // R443: the capacity may have been established in ANOTHER function
        // and travelled back here through a REFERENCE PARAMETER.  This is
        // the LAST fallback: it is asked only when the function itself and
        // the other two channels say nothing, so it can turn an unknown
        // into a number and can never overrule a number that is already
        // known.
        if (size == UNKNOWN_BOUND) {
            Long bytes = referencedCapacityBytes(v, at);
            if (bytes != null && bytes > 0) {
                int esz = elementSizeOfBuffer(v.type());
                if (esz > 0) {
                    return new SizeResult(bytes / esz, Unit.ELEMENTS);
                }
            }
        }
        Unit u = unitsByName.get(v.name());
        if (u == null) u = Unit.UNKNOWN;
        // R437: a cast does not make a new object.  `cast_0 = (wchar*)
        // call_0` names the SAME memory as `call_0`, so the cast carries
        // the unit of what it casts - and the summary knows that unit,
        // because the assignment pass propagates it along the chain
        // (effectiveUnitForVar).  The cast's own name is not in the
        // table, so the direct read above answers UNKNOWN, and the
        // "a size whose unit is not known counts ELEMENTS" convention
        // then multiplied a BYTE count by the element size: a wide
        // buffer read as four times its size, and the copy that
        // overflowed it went unreported.  So the unit is asked for the
        // way the assignment pass asks for it - through the chain.
        if (u == Unit.UNKNOWN && ownerFn != null) {
            Unit through = effectiveUnitForVar(this, ownerFn, v);
            if (through != Unit.UNKNOWN) u = through;
        }
        return new SizeResult(size, u);
    }

    /** R52: bundle of size + unit. */
    public static final class SizeResult {
        public final long size;
        public final Unit unit;
        SizeResult(long size, Unit unit) { this.size = size; this.unit = unit; }
    }

    /**
     * R301: the size of the buffer the named variable designates, in
     * bytes, or null when the summary has no size for it.
     *
     * <p>The question a caller asks about the buffer it hands over is
     * asked about a <em>name</em>, because an address carries a name and
     * nothing else - the type of the designated variable is not
     * recoverable from the address. The byte size is therefore recorded
     * where the type is known.</p>
     *
     * <p>A pointer whose element count is known but whose element size is
     * not has no byte size: the count is in elements and the element
     * size is exactly what is missing. Such a variable answers null, and
     * the caller stays silent - the safe direction.</p>
     *
     * @param name the variable's name
     */
    public Long bytesOfNamed(String name) {
        if (name == null) return null;
        return bytesByName.get(name);
    }

    /**
     * The size of one element of the type, in bytes.
     *
     * <p>An array is counted in elements and a pointer in bytes, so the
     * two have to meet somewhere; this is that place. The OOB checker
     * reads it through {@link OutOfBoundsChecker#elementSizeOfBuffer} so
     * that one reader answers for both.</p>
     *
     * <p>R426: the reader moved UP to the analysis layer
     * ({@link ElementSizes}) - the string-bound tracker needs it too,
     * and the analysis layer must not depend on the rules layer. The
     * logic lives there; this method is the rules layer's way in.</p>
     */
    static int elementByteSize(TacType t) {
        return ElementSizes.elementByteSize(t);
    }

    /**
     * R435: the size of ONE element of the buffer a type names.
     *
     * <p>The other reader answers "how big is the thing this pointer points
     * at"; this one answers "how big is one element of that thing".  The two
     * differ for a pointer to an ARRAY - the C++ {@code new T[N]} shape -
     * where the first answers for the whole array and the second for one
     * {@code T}.</p>
     *
     * @param t the type
     * @return the size of one element, at least one
     */
    static int elementSizeOfBuffer(TacType t) {
        return ElementSizes.elementSizeOfBuffer(t);
    }

    private long sizeOfInternal(TacOperand.TacVar v,
                                 java.util.Set<String> visited) {
        if (!visited.add(v.name() + "#" + v.version())) return UNKNOWN_BOUND;
        // Direct: the var's name is in the summary.
        Long direct = sizesByName.get(v.name());
        if (direct != null) return direct;
        // Indirect: the var was propagated from an array var.
        Long via = pointsToByName.get(v.name());
        if (via != null) return via;
        // R-NEW-4.1: walk one hop through a Cast so
        // `p = (int *)alloca(N)` resolves to N. The
        // Cast's source var (e.g. call_0 from
        // `cast_0 = (int*) call_0`) may have its size
        // recorded in sizesByName when the source is a
        // heap/stack allocator call. Without this, every
        // CWE-805 int/struct family silently dropped to
        // UNKNOWN because the cast var carries type
        // Pointer (not Array) and the arrayLength fallback
        // returned null.
        Long castLen = castSourceSize(v, visited);
        if (castLen != null) return castLen;
        // R-NEW-4.2: walk one hop through an Assign
        // chain. The C-style pattern
        //   `p = q; q = (T*)alloca(N);`
        // goes Assign → Assign → Cast → Call, and the
        // first hop (`p = q`) has no Cast source for the
        // round above to chase. Recurse on the Assign's
        // source so the chain terminates at the Call.
        Long assignLen = assignSourceSize(v, visited);
        if (assignLen != null) return assignLen;
        // R617 (2026-11-17): the address-of cell model. A load
        // through a pointer that was initialised with `&x` reads
        // x's cell, so the loaded value has x's size. Without this
        // hop the Juliet CWE805_struct family (Flow Variant
        // 32/41/44/45/51: "two pointers to the same value inside
        // one function") resolved to UNKNOWN_BOUND and every
        // access through the merged pointer was silently treated
        // as in-bounds.
        Long cellLen = addressCellSize(v, visited);
        if (cellLen != null) return cellLen;
        // R363: walk one hop through a GetElementPtr
        // struct-field projection. The C-style pattern
        //   `struct S { T f[N]; ... } s; ... p = s.f;`
        // lowers to a GEP with base `s` and indices
        // `[0]`. The GEP target's `v.type()` is
        // `Pointer-to-T` (not `T[N]`), so the
        // arrayLength fallback below returns `null`. The
        // GEP-aware path looks at the base's struct
        // layout, projects the indexed field, and
        // returns the field's element count (or byte
        // size for non-array fields). This is the fix
        // for the CWE-121/CWE-122 wchar_t_type_overrun
        // 36-FP-per-CWE bucket, where the pre-R363 code
        // fell through to R49's struct-total bound
        // (32 bytes for the wchar_t_type_overrun struct
        // instead of the 16-element / 64-byte
        // `charFirst` field).
        Long gepLen = gepSourceSize(v, visited);
        if (gepLen != null) return gepLen;
        // R615 (2026-11-17): a MERGED pointer has no single
        // definition, so none of the lookups above can answer for
        // it. Resolve it from the phi's incoming definitions.
        Long phiLen = phiSourceSize(v, visited);
        if (phiLen != null) return phiLen;
        // Last resort: the var's TacType may be an array even
        // after mem2reg stripped the Alloca.
        Long typeLen = arrayLength(v.type());
        if (typeLen != null) return typeLen;
        return UNKNOWN_BOUND;
    }

    /**
     * R615 (2026-11-17): resolve the size of a PHI (merge) variable
     * from its incoming definitions.
     *
     * <p>Why this is needed: a pointer assigned inside a branch and
     * used after the merge is represented as
     * {@code data_2 = phi(data_0@entry, data_1@if_then_1)}. The
     * size tables are keyed by variable name and every one of them
     * is populated from a single DEFINITION, so none of them can
     * answer for the phi itself — {@link #sizeOfInternal} fell
     * through to the declared-type fallback. For a
     * pointer-to-struct that fallback yields null (the type
     * carries an ELEMENT size, not a buffer size), so the bound
     * became {@link #UNKNOWN_BOUND} and every access through the
     * merged pointer was silently treated as in-bounds.</p>
     *
     * <p>Semantics: the merged pointer may hold ANY of the incoming
     * values depending on the path, so the sound bound is the
     * SMALLEST incoming bound (the checker then reports "may be
     * out of bounds" only for accesses that overflow even the
     * tightest incoming buffer). Incoming values whose size cannot
     * be resolved are SKIPPED — an unresolved incoming means
     * "unknown", never "zero".</p>
     *
     * <p>Each incoming is resolved with its own copy of the cycle
     * guard so that one branch's exploration cannot mark a var as
     * visited for a sibling branch.</p>
     */
    private Long phiSourceSize(TacOperand.TacVar v,
                                java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Phi phi)) continue;
                if (!(phi.target() instanceof TacOperand.TacVar dst)) continue;
                if (!dst.name().equals(v.name())
                        || dst.version() != v.version()) {
                    continue;
                }
                long best = UNKNOWN_BOUND;
                for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
                    if (!(inc.source() instanceof TacOperand.TacVar iv)) {
                        continue;
                    }
                    long sz = sizeOfInternal(iv, new java.util.HashSet<>(visited));
                    if (sz == UNKNOWN_BOUND || sz <= 0) continue;
                    if (sz < best) best = sz;
                }
                if (best == UNKNOWN_BOUND) return null;
                return best;
            }
        }
        return null;
    }

    /**
     * R617 (2026-11-17): resolve the size of a value that was loaded
     * through a pointer naming a named object.
     *
     * <p>The pattern (Juliet's CWE805_struct "two pointers to the
     * same value" flow variants):</p>
     * <pre>
     *   twoIntsStruct  *data;
     *   twoIntsStruct **dataPtr1 = &amp;data;
     *   twoIntsStruct **dataPtr2 = &amp;data;
     *   {
     *     twoIntsStruct *data = *dataPtr1;
     *     data = dataBadBuffer;          // 50 elements
     *     *dataPtr1 = data;               // writes data's cell
     *   }
     *   {
     *     twoIntsStruct *data = *dataPtr2;   // reads data's cell
     *     for (i = 0; i &lt; 100; i++) data[i] = source[i];  // OOB
     *   }
     * </pre>
     *
     * <p>The second block's {@code data} is a {@code Load} through
     * {@code dataPtr2}, and {@code dataPtr2} designates the object
     * {@code data}. The object was last written through
     * {@code dataPtr1} — also a pointer to {@code data} — so the
     * loaded value is whatever was stored into that cell. This hop
     * walks exactly that chain: Load address → designated object →
     * stored value → its size.</p>
     *
     * <p>Conservative: when the cell holds several candidate values
     * the SMALLEST resolvable bound wins (same convention as
     * {@link #phiSourceSize}), so a cell that may hold a small buffer
     * is treated as a small buffer.</p>
     */
    private Long addressCellSize(TacOperand.TacVar v,
                                 java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        AddressCells cells = cells();
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Load ld)) continue;
                if (!(ld.target() instanceof TacOperand.TacVar dst)) continue;
                if (!dst.name().equals(v.name())
                        || dst.version() != v.version()) {
                    continue;
                }
                String object = cells.designatedObject(ld.address());
                if (object == null) continue;
                long best = UNKNOWN_BOUND;
                for (TacOperand.TacVar value : cells.cellValues(object)) {
                    long sz = sizeOfInternal(value, visited);
                    if (sz == UNKNOWN_BOUND || sz <= 0) continue;
                    if (sz < best) best = sz;
                }
                if (best != UNKNOWN_BOUND) return best;
                // R446: a C++ REFERENCE BINDING (`int * &r = data;`) reads
                // the cell of the variable it is bound to, and the cell of
                // a plain local variable holds the variable's OWN value.
                // The store-based cell above is empty for such a variable
                // - the value was assigned directly, not through a
                // pointer - so the value that flows through the reference
                // was lost, and the buffer it points at had no size.
                Long refLen = referenceBindingSize(ld, object, visited);
                if (refLen != null) return refLen;
            }
        }
        return null;
    }

    /**
     * R446: the size of the buffer a C++ reference binding reads.
     *
     * <p>A reference binding is the one shape where the ADDRESS of a local
     * variable is taken and then dereferenced: the front end lowers
     * {@code int * &amp;r = data;} as {@code r_0 = &amp;data}, and every
     * read of {@code r} as a load through {@code r_0}.  The load reads the
     * cell of the bound variable, and that cell holds the variable's own
     * value - the value the program assigned to it.</p>
     *
     * <p>The REFERENCE type on the address operand is what tells this shape
     * apart from an ordinary {@code &amp;x} - a pointer to a pointer, whose
     * cell is written through a store and is therefore already covered by
     * {@link #addressCellSize}.  Without that discriminator the new path
     * would change what the pre-existing one says.</p>
     *
     * <p>Conservative: when the bound variable's value cannot be resolved
     * the answer is {@code null} - the caller stays silent rather than
     * inventing a bound.</p>
     */
    private Long referenceBindingSize(TacInstruction.Load ld, String object,
                                      java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        if (!(ld.address() instanceof TacOperand.TacVar addr)) return null;
        if (!(addr.type() instanceof TacType.Reference)) return null;
        TacOperand.TacVar value = cells().localCellValue(object);
        if (value == null) return null;
        long sz = sizeOfInternal(value, visited);
        if (sz == UNKNOWN_BOUND || sz <= 0) return null;
        return sz;
    }

    /** Look up the size via a single Assign hop. The
     *  Assign's source must be a TacVar; we recurse into
     *  the source to continue the chain. R-NEW-4.2. */
    private Long assignSourceSize(TacOperand.TacVar v,
                                  java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && asg.source() instanceof TacOperand.TacVar srcVar) {
                    // Recurse into the source so the chain
                    // walks through more Cast / Assign hops.
                    long rec = sizeOfInternal(srcVar, visited);
                    if (rec != UNKNOWN_BOUND) return rec;
                }
            }
        }
        return null;
    }

    /** R363: look up the size via a single GetElementPtr
     *  struct-field projection. The GEP base is a TacVar
     *  whose type is a {@link TacType.Struct}; the GEP
     *  {@code indices[0]} (when present and a constant
     *  integer) names a field index. Returns the projected
     *  field's element count for arrays (e.g. 16 for
     *  {@code wchar_t[16]}) or the byte size for non-array
     *  fields. Falls back to {@code null} when the GEP
     *  base type is not a struct, when the index is
     *  symbolic, or when the field lookup fails. */
    private Long gepSourceSize(TacOperand.TacVar v,
                                java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.GetElementPtr)) {
                    continue;
                }
                TacInstruction.GetElementPtr gep =
                        (TacInstruction.GetElementPtr) ins;
                TacOperand.TacVar dst = null;
                if (gep.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) gep.target();
                }
                if (dst == null
                        || !dst.name().equals(v.name())
                        || dst.version() != v.version()) {
                    continue;
                }
                if (!(gep.base() instanceof TacOperand.TacVar)) {
                    continue;
                }
                TacOperand.TacVar baseVar =
                        (TacOperand.TacVar) gep.base();
                {
                    // The base's struct type. Try
                    // sizeOfInternal first to chase an
                    // Assign / Cast chain; if that
                    // returns UNKNOWN_BOUND the base
                    // type isn't directly known, so
                    // fall back to the baseVar's
                    // declared type.
                    TacType baseType = baseVar.type();
                    if (baseType == null) return null;
                    // R363: explicit cast — Java 17 doesn't
                    // support unconditional-pattern
                    // `instanceof TacType.Struct s` (that
                    // requires Java 21+). Profile rule:
                    // use explicit cast.
                    TacType.Struct structType = null;
                    if (baseType instanceof TacType.Struct) {
                        structType = (TacType.Struct) baseType;
                    } else {
                        return null;
                    }
                    int fieldIdx = -1;
                    if (gep.indices().isEmpty()) {
                        fieldIdx = 0;   // bare GEP = first field
                    } else {
                        TacOperand idx0 = gep.indices().get(0);
                        // R363: use the existing asConstValue
                        // helper (line 317) which already
                        // boxes primitive Number values to
                        // Long. Going through the helper
                        // also handles the TacConst.value()
                        // == null case (the helper returns
                        // null for that).
                        Long constIdx = asConstValue(idx0);
                        if (constIdx != null) {
                            fieldIdx = (int) constIdx.longValue();
                        } else {
                            // Symbolic index: bail.
                            // (Real-world code with
                            // `arr[loopvar].field` would
                            // need a range analysis here;
                            // R363 covers the common
                            // constant-0 case.)
                            return null;
                        }
                    }
                    if (fieldIdx < 0 || fieldIdx >= structType.fields().size()) {
                        return null;
                    }
                    TacType fieldType = structType.fields().get(fieldIdx);
                    // The OOB checker compares
                    // `concreteSize > bound` and
                    // `concreteSize` is in bytes. The
                    // checkCallSize caller will
                    // multiply by pointee size for
                    // R200 sourceName emission, but
                    // the FORWARD fire threshold uses
                    // element count (the pre-R362
                    // semantics). We return the
                    // element count for arrays; the
                    // byte size for non-array fields
                    // (so the forward threshold
                    // doesn't over-fire on `p.field`
                    // where p is a wchar_t*).
                    if (fieldType instanceof TacType.Array) {
                        TacType.Array arr = (TacType.Array) fieldType;
                        return Math.max(1, arr.length());
                    }
                    return (long) fieldType.sizeBytes();
                }
            }
        }
        return null;
    }

    /** Look up the size of the source of a Cast that
     *  produced {@code v}, recursing through a single
     *  Assign hop so {@code p = q; q = (T*) call}
     *  resolves to {@code call}'s size. R-NEW-4.1. */
    private Long castSourceSize(TacOperand.TacVar v,
                                 java.util.Set<String> visited) {
        if (ownerFn == null) return null;
        for (TacBasicBlock block : ownerFn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    TacOperand src = ca.source();
                    if (src instanceof TacOperand.TacVar srcVar) {
                        // R615 (2026-11-17): the exact-SSA size wins
                        // over the bare-name one. Without it, a
                        // function with two same-shaped allocations
                        // (`ALLOCA(50*sizeof(S))` and
                        // `ALLOCA(100*sizeof(S))`) resolved every
                        // chain through the SECOND call result to
                        // the FIRST call's size.
                        Long exact = sizesBySsa.get(ssaKey(srcVar));
                        if (exact != null) return exact;
                        Long s = sizesByName.get(srcVar.name());
                        if (s != null) return s;
                        Long via = pointsToByName.get(srcVar.name());
                        if (via != null) return via;
                        // Recurse one hop so `p = (T*) q; q = ...`
                        // still finds the underlying size.
                        Long rec = sizeOfInternal(srcVar, visited);
                        if (rec != UNKNOWN_BOUND) return rec;
                    }
                    return null;
                }
            }
        }
        return null;
    }

    /** Diagnostic: dump everything we know about a given
     *  var name. */
    String debugInfo(String name) {
        // R412: debug helper accepts a bare name (no version);
        // pick the first ssaKey with that base name so the
        // diagnostic surfaces a real value when one exists.
        Long s = null;
        Long p = null;
        for (var e : sizesByName.entrySet()) {
            int idx = e.getKey().lastIndexOf('_');
            String base = (idx > 0) ? e.getKey().substring(0, idx) : e.getKey();
            if (base.equals(name)) { s = e.getValue(); break; }
        }
        for (var e : pointsToByName.entrySet()) {
            int idx = e.getKey().lastIndexOf('_');
            String base = (idx > 0) ? e.getKey().substring(0, idx) : e.getKey();
            if (base.equals(name)) { p = e.getValue(); break; }
        }
        return "name=" + name
                + " sizesByName=" + s
                + " pointsToByName=" + p;
    }
}
