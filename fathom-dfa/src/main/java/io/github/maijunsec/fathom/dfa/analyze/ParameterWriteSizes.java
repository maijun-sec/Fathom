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

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;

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
 * <p>Only the copy family is counted -
 * {@code memcpy} / {@code memmove} / {@code wmemcpy} / {@code wmemmove}
 * and {@code strncpy} / {@code strncat} / {@code wcsncpy} / {@code
 * wcsncat}. The size of such a copy is read by {@link CopySizes}: a size
 * that is a <b>number</b> is that number, and a size that is a
 * <b>length expression</b> ({@code strlen(src) + 1}) is an <b>upper
 * bound</b> on the size, because the string may be shorter than its
 * bound. A copy whose size the callee cannot pin down says nothing
 * about the size of the write, and a write of an unknown size is exactly
 * the shape that would turn a sound check into a guessing one.</p>
 *
 * <p>R434 adds the second reading.  The size of a copy is not always a
 * number - the corpus writes it as the LENGTH of the source - and the
 * length is a fact the program has (the string bound tracker holds it).
 * Before R434 this class asked only the constant facts, so it could not
 * answer for such a copy: the helper said nothing about its parameter,
 * and the caller had nothing to compare.</p>
 *
 * <p>R423 adds the family whose size is <b>not an argument</b>:
 * {@code strcpy} / {@code wcscpy} copy a string, so the number of bytes
 * they write is the length of their source.  The callee knows its own
 * source - the string-bound tracker says how long that string is at most
 * - so the callee can say how many bytes it writes into its parameter,
 * and the caller can compare it with the size of the buffer it passes.
 * Before R423 the statement was missing, and the caller had nothing to
 * compare: a helper that copied a long string into a caller's short
 * buffer was silent.</p>
 *
 * <p>The tracker is a <b>shared reader</b> and it lives in this package
 * with the summary that asks it: the framework must not depend on the
 * rules, and the rule that knows a string's length is a reader of the
 * program, not of a rule.</p>
 *
 * <p>R444 adds the <b>place</b> of the write.  A copy writes THROUGH a
 * pointer, and the buffer it writes into is one dereference below the
 * pointer's own place.  For a plain pointer parameter the two coincide -
 * the buffer is the parameter's pointee - but for a POINTER-TO-POINTER
 * parameter they do not: the callee reads the inner pointer out of the
 * parameter and writes into the buffer that pointer names, which is the
 * caller's buffer, one step further down.  So the statement keeps two
 * tables: the writes that land in the parameter's pointee, and the writes
 * that land in the buffer BEHIND the pointer the parameter holds.  The
 * caller judges each against the place it knows, and the two places are
 * not interchangeable - a write into the caller's pointer variable is not
 * a write into the buffer it names.</p>
 */
public final class ParameterWriteSizes {

    /** Formal parameter index -> bytes written into that parameter's buffer. */
    private final Map<Integer, Long> bytesByFormal;

    /**
     * R444: formal parameter index -> bytes written into the buffer BEHIND
     * the pointer that parameter holds.
     *
     * <p>The parameter is a pointer to a pointer: the callee reads the
     * inner pointer out of it and writes through that, so the bytes land
     * in the buffer the caller named - not in the parameter's pointee.
     * The caller therefore has to hand over the ADDRESS of one of its
     * pointers, and the buffer it has to compare is the one that pointer
     * names.</p>
     */
    private final Map<Integer, Long> bytesBehindByFormal;

    private ParameterWriteSizes(Map<Integer, Long> bytesByFormal,
                                Map<Integer, Long> bytesBehindByFormal) {
        this.bytesByFormal = bytesByFormal;
        this.bytesBehindByFormal = bytesBehindByFormal;
    }

    /**
     * The answer for one function.
     *
     * @param fn the function
     */
    public static ParameterWriteSizes of(TacFunction fn) {
        Map<Integer, Long> bytes = new LinkedHashMap<>();
        Map<Integer, Long> behind = new LinkedHashMap<>();
        if (fn == null) return new ParameterWriteSizes(bytes, behind);
        List<TacOperand.TacVar> params = fn.parameters();
        if (params.isEmpty()) return new ParameterWriteSizes(bytes, behind);
        // The constant facts are only needed when a size argument is not
        // a literal, so they are built on demand.
        ConstantFacts[] facts = new ConstantFacts[1];
        // R423: the string-bound tracker is only needed when a copy's
        // size is the length of its source, so it is built on demand too.
        StringBoundTracker[] bounds = new StringBoundTracker[1];
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String name = CalleeTargets.sinkOperandName(c.function());
                if (name == null) continue;
                SizeArguments.Family family = SizeArguments.familyOf(name);
                int sizeArg = sizeArgumentOf(family);
                Long size;
                if (sizeArg >= 0) {
                    if (c.arguments().size() <= sizeArg) continue;
                    TacOperand sizeOp = c.arguments().get(sizeArg);
                    // A size that is a NUMBER is the size.
                    size = numberOf(sizeOp, facts, fn);
                    if (size == null) {
                        // R434: a size that is a LENGTH is an upper bound on
                        // the size - the string may be shorter than its
                        // bound.  The fold is the ONE reader of that shape:
                        // the out-of-bounds checker asks it at the sink, and
                        // this class asks it here, so the two sides cannot
                        // disagree about the size of the same copy.
                        long bound = CopySizes.upperBoundBytes(
                                fn, sizeOp, tracker(bounds, fn),
                                CopySizes.sourceElementBytes(c));
                        size = bound > 0 ? bound : null;
                    } else if (SizeArguments.sizeUnit(family)
                            == SizeArguments.Unit.ELEMENTS) {
                        // R435: the size of the WIDE bounded-string family
                        // is a count of WIDE CHARACTERS, and the statement
                        // of this class is in BYTES - the capacity it is
                        // compared with is in bytes too.  Counting elements
                        // against bytes compares a hundred characters with
                        // two hundred bytes and never fires.
                        int esz = CopySizes.sourceElementBytes(c);
                        if (esz <= 1) {
                            // The element size is not known: the count of
                            // elements is all that is known, and it is not
                            // a count of bytes.
                            size = null;
                        } else {
                            try {
                                size = Math.multiplyExact(size, esz);
                            } catch (ArithmeticException overflow) {
                                size = null;
                            }
                        }
                    }
                } else {
                    // R423: a copy whose size is the length of its
                    // SOURCE.  The callee knows its own source.
                    size = stringCopySize(name, c, bounds, fn);
                    if (size == null) continue;
                }
                if (size == null || size <= 0) continue;
                if (c.arguments().isEmpty()) continue;
                TacOperand destination = c.arguments().get(0);
                // R444: the place of the write decides which table the
                // statement belongs to - and the caller has to be able to
                // JUDGE that place.
                //
                //   - the whole pointee (the path is empty): the caller
                //     hands over that buffer and knows how big it is;
                //   - ONE dereference below the pointee (the path is the
                //     dereference step): the caller handed over the
                //     ADDRESS of one of its pointers, and the buffer that
                //     pointer names is the one being written;
                //   - anything else (an ELEMENT of the pointee): the
                //     caller cannot judge that place - the buffer behind
                //     the element is a different question - so the old
                //     reader's answer is used, and THAT is the statement
                //     this class made before R444.
                ParameterTargets.Target place =
                        ParameterTargets.ofWriteThrough(fn, destination, params);
                if (place != null && isBehindPointer(place)) {
                    behind.merge(place.parameter(), size, Math::max);
                    continue;
                }
                if (place != null && place.path().isEmpty()) {
                    bytes.merge(place.parameter(), size, Math::max);
                    continue;
                }
                // Where the copy lands: the formal parameter whose buffer
                // it writes. A path inside the pointee is ignored on
                // purpose - the write then counts from the start of the
                // buffer, which under-reports and never over-reports.
                ParameterTargets.Target target =
                        ParameterTargets.of(fn, destination, params);
                if (target == null) continue;
                bytes.merge(target.parameter(), size, Math::max);
            }
        }
        return new ParameterWriteSizes(bytes, behind);
    }

    /**
     * R444: does this place name the buffer BEHIND the pointer the
     * parameter holds?
     *
     * <p>The place is a path relative to the parameter's pointee, and the
     * step that names the buffer one dereference below it is the
     * dereference step ({@link ParamPath#DEREF}).  A path with more steps
     * names a place inside that buffer, and the caller cannot judge
     * it.</p>
     *
     * @param target the place of the write
     * @return whether the write lands behind the pointer
     */
    private static boolean isBehindPointer(ParameterTargets.Target target) {
        return target.path().size() == 1
                && ParamPath.DEREF.equals(target.path().get(0));
    }

    /**
     * R423: the bytes a copy of a STRING writes into its destination.
     *
     * <p>{@code strcpy} and {@code wcscpy} have no length argument: the
     * number of bytes they write is the length of the source plus its
     * terminator.  The tracker of the callee's own body says how long
     * that source is at most, so the callee can make the statement the
     * caller needs.</p>
     *
     * <p>Only the two functions that <b>overwrite</b> the destination
     * count.  {@code strcat} appends, so the number of bytes the
     * destination has to hold also depends on what it holds already -
     * and that is the caller's business, not the callee's.  Leaving
     * {@code strcat} out keeps the statement true.</p>
     *
     * @param name   the name of the copy
     * @param c      the call
     * @param bounds the tracker of this function, built on demand
     * @param fn     the function
     * @return the bytes written, or null when the copy's size is not
     *         known
     */
    private static Long stringCopySize(String name, TacInstruction.Call c,
                                        StringBoundTracker[] bounds,
                                        TacFunction fn) {
        boolean wide = name.toLowerCase(java.util.Locale.ROOT)
                .startsWith("wcscpy");
        if (!wide && !name.toLowerCase(java.util.Locale.ROOT)
                .startsWith("strcpy")) {
            return null;
        }
        if (c.arguments().size() < 2) return null;
        if (bounds[0] == null) bounds[0] = StringBoundTracker.forFunction(fn);
        TacOperand src = c.arguments().get(1);
        long bound = wide ? bounds[0].wcslenBoundOf(src)
                          : bounds[0].strlenBoundOf(src);
        if (bound == StringBoundTracker.UNKNOWN_BOUND) return null;
        // The copy writes the string AND its terminator.  A bound that
        // cannot take one more byte says nothing.
        if (bound >= Long.MAX_VALUE - 1) return null;
        long elements = bound + 1;
        if (!wide) {
            // A character is one byte, so a count of characters is a
            // count of bytes.
            return elements;
        }
        // R433: a WIDE copy writes ELEMENTS, and the statement of this
        // class is in BYTES - the capacity it is compared with (the
        // size of the buffer the caller passes) is in bytes too.
        // Counting elements against bytes would compare 11 elements
        // with 40 bytes and never fire.
        int esz = ElementSizes.elementByteSize(src.type());
        if (esz <= 1) {
            // The element size is not known: the count of elements is
            // all that is known, and it is not a count of bytes.
            return null;
        }
        try {
            return Math.multiplyExact(elements, esz);
        } catch (ArithmeticException overflow) {
            return null;
        }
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

    /**
     * R444: the bytes the function writes into the buffer BEHIND the
     * pointer the given formal parameter holds, or null when it writes
     * nothing there.
     *
     * <p>That is a different place from {@link #bytesFor}: the first is
     * the parameter's own pointee, the second the buffer the pointer
     * stored in the parameter names.  The caller owns that buffer, and the
     * two places have to be judged against two different answers.</p>
     *
     * @param formalIndex the index of the formal parameter
     */
    public Long bytesBehindFor(int formalIndex) {
        return bytesBehindByFormal.get(formalIndex);
    }

    /** True when the function writes into no formal parameter at all. */
    public boolean isEmpty() {
        return bytesByFormal.isEmpty() && bytesBehindByFormal.isEmpty();
    }

    /** The empty statement - a function that writes into no parameter. */
    private static final ParameterWriteSizes EMPTY =
            new ParameterWriteSizes(new LinkedHashMap<>(), new LinkedHashMap<>());

    /**
     * R432: the statements of a whole program, with the transitive step.
     *
     * <p>A function that hands one of its formal parameters to a callee
     * which writes into that argument writes into the parameter itself -
     * the write happens, only further down the stack.  Without that step
     * the statement stops at the function that copies, and a pointer that
     * travels through one helper is measured against nothing: the helper
     * says nothing about the parameter it forwards, so the caller cannot
     * tell that the buffer is too small.</p>
     */
    public static final class Program {

        /** The statement of each function. */
        private final Map<TacFunction, ParameterWriteSizes> byFunction;

        private Program(Map<TacFunction, ParameterWriteSizes> byFunction) {
            this.byFunction = byFunction;
        }

        /**
         * The statement of one function.
         *
         * @param fn the function
         * @return the statement - never null
         */
        public ParameterWriteSizes of(TacFunction fn) {
            ParameterWriteSizes s = byFunction.get(fn);
            return s == null ? EMPTY : s;
        }
    }

    /**
     * R432: the statements of every function of the program, transitive.
     *
     * <p>The table is built to a <b>fixed point</b>: the direct statements
     * are the starting point, and every round adds the writes a function
     * hands on to a callee.  The values only grow - a function writes at
     * least as much as the largest of the writes into that parameter - and
     * every value comes from a direct statement, so the rounds stop.</p>
     *
     * <p>The chain has to be solved to the end: a pointer can travel
     * through two, three and four helpers before it is released, and a
     * statement that stops at the first hop leaves the rest of the chain
     * silent.</p>
     *
     * @param functions the functions of the program
     * @return the table
     */
    public static Program program(Collection<TacFunction> functions) {
        Map<TacFunction, Map<Integer, Long>> table = new LinkedHashMap<>();
        Map<TacFunction, Map<Integer, Long>> behindTable = new LinkedHashMap<>();
        for (TacFunction fn : functions) {
            ParameterWriteSizes direct = of(fn);
            table.put(fn, new LinkedHashMap<>(direct.bytesByFormal));
            behindTable.put(fn, new LinkedHashMap<>(direct.bytesBehindByFormal));
        }
        for (int round = 0; round < MAX_ROUNDS; round++) {
            boolean changed = false;
            for (TacFunction fn : functions) {
                List<TacOperand.TacVar> params = fn.parameters();
                if (params.isEmpty()) continue;
                Map<Integer, Long> mine = table.get(fn);
                Map<Integer, Long> mineBehind = behindTable.get(fn);
                if (mine == null || mineBehind == null) continue;
                for (TacBasicBlock block : fn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        if (!(ins instanceof TacInstruction.Call c)) continue;
                        String name = CalleeTargets.sinkOperandName(c.function());
                        if (name == null) continue;
                        TacFunction callee = ReverseTaintWalker.resolveCallee(name);
                        if (callee == null) continue;
                        Map<Integer, Long> calleeWrites = table.get(callee);
                        if (calleeWrites == null) {
                            // The callee is not in the table, so all that
                            // is known about it is its DIRECT statement.
                            calleeWrites = of(callee).bytesByFormal;
                            if (calleeWrites.isEmpty()) continue;
                        }
                        // R444: the same step for the writes that land
                        // BEHIND the pointer the parameter holds: a
                        // function that hands its pointer parameter to a
                        // callee that writes through it writes through it
                        // as well, only further down the stack.
                        Map<Integer, Long> calleeBehind =
                                behindTable.get(callee);
                        if (calleeBehind == null) {
                            calleeBehind = of(callee).bytesBehindByFormal;
                        }
                        for (int i = 0; i < c.arguments().size(); i++) {
                            // The argument has to BE a formal parameter of
                            // this function: a local that was copied from
                            // one is the caller's business, not a write
                            // through the parameter.
                            int mine_ = ParameterTargets.parameterIndex(
                                    c.arguments().get(i), params);
                            if (mine_ < 0) continue;
                            Long written = calleeWrites.get(i);
                            if (written != null) {
                                Long old = mine.get(mine_);
                                if (old == null || written > old) {
                                    mine.put(mine_, written);
                                    changed = true;
                                }
                            }
                            Long behind = calleeBehind.get(i);
                            if (behind != null) {
                                Long oldBehind = mineBehind.get(mine_);
                                if (oldBehind == null || behind > oldBehind) {
                                    mineBehind.put(mine_, behind);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if (!changed) break;
        }
        Map<TacFunction, ParameterWriteSizes> result = new LinkedHashMap<>();
        for (TacFunction fn : functions) {
            Map<Integer, Long> bytes = table.get(fn);
            Map<Integer, Long> behind = behindTable.get(fn);
            result.put(fn, bytes == null ? EMPTY
                    : new ParameterWriteSizes(bytes,
                            behind == null ? new LinkedHashMap<>() : behind));
        }
        return new Program(result);
    }

    /** How many rounds the fixed point of the program table runs at most. */
    private static final int MAX_ROUNDS = 8;

    /**
     * The argument that carries the size of a copy, or -1 when the callee
     * is not a copy with a bounded size.
     *
     * <p>R427: the shape lives in {@link SizeArguments} - one reader of
     * "where does the size of a write live".  Only the COPY families
     * count here: a printf writes AT MOST the size it carries, which is a
     * different statement from "this many bytes are written into the
     * buffer", and the two statements belong to different mechanisms.</p>
     */
    private static int sizeArgumentOf(SizeArguments.Family family) {
        if (family != SizeArguments.Family.MEMCPY
                && family != SizeArguments.Family.STRNCPY
                && family != SizeArguments.Family.WSTRNCPY) {
            return -1;
        }
        return SizeArguments.sizeIndex(family);
    }

    /**
     * The numeric value of the operand, when it is one.
     *
     * <p>A literal is read directly; anything else goes through the
     * function's constant facts, which fold the shapes a size argument
     * takes in practice ({@code 10 * sizeof(int)}).</p>
     */
    private static Long numberOf(TacOperand op, ConstantFacts[] facts, TacFunction fn) {
        if (facts[0] == null) facts[0] = ConstantFacts.of(fn);
        return CopySizes.constantOf(op, facts[0]);
    }

    /**
     * R434: the tracker of this function, built on demand.
     *
     * <p>It is only needed when the size of a copy is a LENGTH, and it is
     * a scan of the whole body - so it is not built for the copies whose
     * size is a number.</p>
     */
    private static StringBoundTracker tracker(StringBoundTracker[] bounds,
                                              TacFunction fn) {
        if (bounds[0] == null) bounds[0] = StringBoundTracker.forFunction(fn);
        return bounds[0];
    }
}
