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
package org.fathom.dfa.analyze.pointer;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import org.fathom.dfa.analyze.CfgLiveness;
import org.fathom.dfa.analyze.ParamReads;
import org.fathom.tac.ir.BinaryOperator;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * R352: the <b>net</b> offset of a pointer.
 *
 * <p>The question CWE-761 asks is "is this pointer at the <em>start</em> of
 * its buffer?".  The question that was answered instead was "was this
 * pointer <em>advanced</em>?".  The two are not the same: a pointer that was
 * advanced and then moved back is at the start again, and releasing it is
 * legal:</p>
 *
 * <pre>
 *   data = data + 1;      // advanced
 *   data = data - 1;      // ... and back
 *   free(data);           // legal: the pointer is at the start again
 * </pre>
 *
 * <p>The engine reported that release, because the fact it kept was "an
 * advance happened", not "the pointer is <em>at</em> an offset".</p>
 *
 * <p>This class answers the second question.  The net offset of a pointer is
 * the sum of the pointer-arithmetic steps along the chain of versions that
 * produced it, counted from the allocation it came from.  The chain is
 * followed per <b>version</b> (the SSA identity {@code name_version}), so
 * two versions of one variable are two different places.</p>
 *
 * <h3>"Not known" is an answer of its own</h3>
 *
 * <p>The offset is a number only when the whole chain can be read.  It
 * cannot when:</p>
 *
 * <ul>
 *   <li>the chain does not reach an allocation - the pointer came from
 *       somewhere the function cannot see (a parameter), so how far it is
 *       from the start of <em>its</em> buffer is not known;</li>
 *   <li>a version is written more than once - the loop phi writes the same
 *       variable the entry block wrote, and which of the two the reader
 *       sees must not decide the answer;</li>
 *   <li>the version is written <em>inside a loop</em> - the write may have
 *       happened any number of times, so the offset is not a number but
 *       "however far the loop ran".</li>
 * </ul>
 *
 * <p>Every one of those answers "not known", and "not known" is reported as
 * such - never as zero.  A pointer whose offset is not known is NOT
 * presumed to be at the start: the rule that uses this has to stay on the
 * safe side.</p>
 *
 * <p>The reader is per function: the variables of two functions can share a
 * name and mean different things.</p>
 */
public final class PointerOffsets {

    /**
     * The instructions that define each version.  A version with more than
     * one definition has no single offset, so the list is kept rather than
     * collapsed into a map.
     */
    private final Map<String, List<TacInstruction>> definitions =
            new LinkedHashMap<>();

    /** The memoized offsets: the offset of a version, or null when unknown. */
    private final Map<String, Integer> offsets = new HashMap<>();

    /**
     * R354: the memoized MOVEMENTS - the offset of a version counted
     * from the value its parameter arrived with.
     */
    private final Map<String, Integer> movements = new HashMap<>();

    /**
     * R354: the versioned names of the function's parameters.
     *
     * <p>A movement is counted from the value a parameter arrived with,
     * so the chain has to stop there: the parameter's own version is the
     * base of the movement, and what lies behind it (where the value
     * came from) is not this reader's business.</p>
     */
    private final Set<String> parameterVersions = new LinkedHashSet<>();

    /**
     * R354: the version a parameter arrived with, by base name.
     */
    private final Map<String, String> parameterVersionByBase = new LinkedHashMap<>();

    /**
     * R354: the last version each variable was written with, by base
     * name.
     *
     * <p>The movement of a parameter is the movement of the version the
     * function left it at - so the reader has to know which version that
     * is.</p>
     */
    private final Map<String, String> lastVersionByBase = new LinkedHashMap<>();

    /** The CFG, for the question "is this write inside a loop?". */
    private final CfgLiveness cfg;

    /** Tells the reader that a call result is a fresh buffer. */
    private final Predicate<TacInstruction.Call> isAllocation;

    private PointerOffsets(TacFunction fn,
                           Predicate<TacInstruction.Call> isAllocation) {
        this.cfg = CfgLiveness.of(fn);
        this.isAllocation = isAllocation;
        if (fn == null) return;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar target = definedVar(ins);
                if (target == null) continue;
                definitions.computeIfAbsent(target.toString(), k -> new ArrayList<>())
                        .add(ins);
                lastVersionByBase.put(target.name(), target.toString());
            }
        }
        for (TacOperand.TacVar p : fn.parameters()) {
            parameterVersions.add(p.toString());
            parameterVersionByBase.put(p.name(), p.toString());
        }
    }

    /**
     * The reader for one function.
     *
     * @param fn           the function
     * @param isAllocation tells the reader that a call result is the start
     *                     of a fresh buffer - the alloc family is the
     *                     caller's business, not the reader's
     */
    public static PointerOffsets of(TacFunction fn,
                                    Predicate<TacInstruction.Call> isAllocation) {
        return new PointerOffsets(fn, isAllocation);
    }

    /**
     * The net offset of the pointer this version holds, or null when it
     * cannot be established.
     *
     * @param version the versioned name ({@code name_version})
     */
    public Integer offsetOf(String version) {
        if (version == null) return null;
        if (offsets.containsKey(version)) return offsets.get(version);
        Integer out = compute(version, new LinkedHashSet<>(), false);
        offsets.put(version, out);
        return out;
    }

    /**
     * R354: the net movement this function applied to the parameter with
     * that base name, counted from the value the parameter arrived with.
     *
     * <p>The release rule asks "is this pointer at the start of its
     * buffer?".  A function that holds a pointer BY REFERENCE holds the
     * caller's variable, so a movement of that parameter is a movement of
     * the caller's pointer - and the caller's release is then at an
     * offset.  The movement has to be counted, not merely noticed: the
     * same discipline the offset itself obeys, so a parameter that was
     * moved out and back is at the start again.</p>
     *
     * @param baseName the base name of the parameter
     * @return the movement in elements, or null when it cannot be
     *         established
     */
    public Integer movementOfParameter(String baseName) {
        if (baseName == null) return null;
        String version = lastVersionByBase.get(baseName);
        if (version == null) {
            // The parameter was never written: it still holds the value
            // it arrived with, so it was not moved.
            version = parameterVersionByBase.get(baseName);
            if (version == null) return null;
            return Integer.valueOf(0);
        }
        if (movements.containsKey(version)) return movements.get(version);
        Integer out = compute(version, new LinkedHashSet<>(), true);
        movements.put(version, out);
        return out;
    }

    /**
     * Whether the pointer is provably at the start of its buffer.
     *
     * <p>"Provably" is the whole point: a pointer whose offset is not known
     * is not at the start as far as this reader is concerned.</p>
     */
    public boolean isAtStart(String version) {
        Integer off = offsetOf(version);
        return off != null && off == 0;
    }

    // ---------------------------------------------------------- internals

    /**
     * The version an instruction defines.
     *
     * <p>The shared reader ({@link ParamReads#targetOf}) names the
     * variables the ordinary instructions define.  The two phi forms are
     * added here, because they define a variable <em>as well</em> - and a
     * variable a phi writes is a variable with TWO definitions, which is
     * exactly the case this reader has to see: the loop phi writes the
     * same version the entry block wrote, and which of the two wins must
     * not decide the answer.</p>
     */
    private static TacOperand.TacVar definedVar(TacInstruction ins) {
        TacOperand target = ParamReads.targetOf(ins);
        if (target == null && ins instanceof TacInstruction.Phi phi) {
            target = phi.target();
        }
        if (target == null && ins instanceof TacInstruction.LoopPhi loopPhi) {
            target = loopPhi.target();
        }
        if (target instanceof TacOperand.TacVar tv) return tv;
        return null;
    }

    /** The single instruction that defines the version, or null. */
    private TacInstruction definer(String version) {
        List<TacInstruction> defs = definitions.get(version);
        if (defs == null || defs.size() != 1) return null;
        return defs.get(0);
    }

    /**
     * The offset of a version, walking the chain that produced it.
     *
     * @param relative R354: count from the value the parameter arrived
     *                  with instead of from the allocation
     */
    private Integer compute(String version, Set<String> visiting,
                            boolean relative) {
        TacInstruction def = definer(version);
        if (def == null) {
            // The chain ends here.  When it ends at a PARAMETER, the
            // value it arrived with is the base of the movement - what
            // lies behind it is not this reader's business.  When it
            // ends anywhere else, the movement is not known.
            if (relative && parameterVersions.contains(version)) {
                return Integer.valueOf(0);
            }
            return null;
        }
        if (!visiting.add(version)) return null;
        try {
            return valueOf(def, visiting, relative);
        } finally {
            visiting.remove(version);
        }
    }

    /** The offset a definition gives the variable it defines. */
    private Integer valueOf(TacInstruction def, Set<String> visiting,
                            boolean relative) {
        // R352: a version written inside a loop may have been written
        // any number of times, so its offset is not a number.
        if (loopWritten(def)) return null;
        if (def instanceof TacInstruction.Assign assign) {
            if (!(assign.source() instanceof TacOperand.TacVar src)) return null;
            TacInstruction producer = definer(src.toString());
            if (producer instanceof TacInstruction.BinaryOp bo) {
                return arithmetic(bo, visiting, relative);
            }
            // A copy: the value keeps the offset of the value it was
            // copied from.
            return compute(src.toString(), visiting, relative);
        }
        if (def instanceof TacInstruction.Cast cast) {
            if (cast.source() instanceof TacOperand.TacVar src) {
                return compute(src.toString(), visiting, relative);
            }
            return null;
        }
        if (def instanceof TacInstruction.Call call) {
            if (relative) {
                // R354: the value is not the one the parameter arrived
                // with, so the movement from it is not a number this
                // reader knows.
                return null;
            }
            // The result of an allocation is the start of a fresh buffer.
            return isAllocation != null && isAllocation.test(call)
                    ? Integer.valueOf(0) : null;
        }
        if (def instanceof TacInstruction.Alloc) {
            // C++ `new T` - the start of a fresh object, and not the
            // value the parameter arrived with either.
            return relative ? null : Integer.valueOf(0);
        }
        return null;
    }

    /**
     * The offset a pointer-arithmetic expression leaves behind.
     *
     * <p>{@code base + k} is {@code k} elements further on than the base,
     * {@code base - k} is {@code k} elements back.  A step that is not a
     * known constant, or a subtraction the other way round, is not
     * pointer arithmetic this reader can count.</p>
     */
    private Integer arithmetic(TacInstruction.BinaryOp bo,
                               Set<String> visiting, boolean relative) {
        if (bo.op() != BinaryOperator.PLUS && bo.op() != BinaryOperator.MINUS) {
            return null;
        }
        TacOperand.TacVar base = null;
        Long step = null;
        int sign = 0;
        if (bo.left() instanceof TacOperand.TacVar lv) {
            Long k = constantOf(bo.right());
            if (k != null) {
                base = lv;
                step = k;
                sign = bo.op() == BinaryOperator.PLUS ? 1 : -1;
            }
        }
        if (base == null && bo.op() == BinaryOperator.PLUS
                && bo.right() instanceof TacOperand.TacVar rv) {
            Long k = constantOf(bo.left());
            if (k != null) {
                base = rv;
                step = k;
                sign = 1;
            }
        }
        if (base == null || step == null) return null;
        Integer baseOffset = compute(base.toString(), visiting, relative);
        if (baseOffset == null) return null;
        return Integer.valueOf(baseOffset.intValue() + sign * step.intValue());
    }

    /** The integer value of a literal operand, or null. */
    private static Long constantOf(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object raw = c.value();
        if (raw instanceof Number n) return n.longValue();
        if (raw instanceof Character ch) return (long) ch.charValue();
        return null;
    }

    /**
     * Whether the instruction is written inside a loop.
     *
     * <p>A block is in a loop when one of its live successors can reach it
     * again - that is the back edge.  The CFG reader
     * ({@link CfgLiveness}) answers "can control flow go from here to
     * there", and it answers "yes" when the CFG does not say, so an
     * incomplete CFG makes every write look loop-carried.  That is the
     * conservative answer: the offset stays unknown and the rule that uses
     * it keeps reporting.</p>
     */
    private boolean loopWritten(TacInstruction ins) {
        String label = cfg.blockOf(ins);
        if (label == null) return false;
        TacBasicBlock block = cfg.blockByLabel(label);
        if (block == null) return false;
        for (String succ : cfg.liveSuccessors(block)) {
            if (cfg.canReach(succ, label)) return true;
        }
        return false;
    }
}
