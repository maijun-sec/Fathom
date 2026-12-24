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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.Optional;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;

/**
 * R434: the SIZE of a copy - one reader of the shape.
 *
 * <p>A copy is bounded by an argument, and that argument is not always a
 * number.  The corpus writes the size of its copies as the LENGTH of the
 * source, with or without the terminator:</p>
 *
 * <pre>
 *   memcpy(dst, src, (strlen(src) + 1) * sizeof(char));
 *   strncpy(dst, src, strlen(src) + 1);
 * </pre>
 *
 * <p>The length of a string is a fact the program already has - the string
 * bound tracker holds it - so the size of such a copy is known too, as an
 * <b>upper bound</b>: the string may be shorter than its bound.</p>
 *
 * <p>The fold used to live in the out-of-bounds checker, and it was asked at
 * the SINK: "how many bytes does this copy write into the buffer I can
 * see?".  The side that needs the same number is the one that makes the
 * STATEMENT about a formal parameter - "this many bytes are written into my
 * parameter" - and that side could not ask: it only asked the constant
 * facts, and a length is not a constant.  So a helper that copied eleven
 * bytes into a caller's ten-byte buffer said <b>nothing</b>, and the caller
 * had nothing to compare.</p>
 *
 * <p>Two readers of one shape are two verdicts, so the fold lives here, in
 * the analysis layer, and both sides ask it.</p>
 *
 * <h3>The unit</h3>
 *
 * <p>The size of a copy is a count of BYTES, and the capacity of a buffer
 * is a count of bytes too - so the two meet in bytes.  The LENGTH of a
 * string is a count of ELEMENTS, and the element size of the source is what
 * turns one into the other (R424).  An explicit multiplier - the
 * {@code sizeof(char)} of the corpus - already carries that conversion, so
 * it is applied once and not twice.</p>
 */
public final class CopySizes {

    private CopySizes() { }

    /**
     * The number a size argument carries, when it carries a number.
     *
     * @param sizeOp the size argument
     * @param facts  the constant facts of the function
     * @return the number, or null when the argument is not a number
     */
    public static Long constantOf(TacOperand sizeOp, ConstantFacts facts) {
        if (sizeOp instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i) return i.longValue();
            if (v instanceof Long l) return l;
        }
        if (facts == null) return null;
        Optional<Number> n = facts.asNumberConst(sizeOp);
        return n.isPresent() ? n.get().longValue() : null;
    }

    /**
     * The element size of the copy's SOURCE - the source is what the size
     * argument counts, so its element size is what turns a count of
     * elements into a count of bytes.
     *
     * @param c the call
     * @return the element size in bytes, at least one
     */
    public static int sourceElementBytes(TacInstruction.Call c) {
        if (c.arguments().size() >= 2
                && c.arguments().get(1) instanceof TacOperand.TacVar srcVar) {
            return Math.max(1, ElementSizes.elementByteSize(srcVar.type()));
        }
        return 1;
    }

    /**
     * R434: an upper bound on the number of BYTES a copy writes, when its
     * size argument is a length expression.
     *
     * <p>The recognised shapes, in the order they are asked:</p>
     * <ul>
     *   <li>{@code size = X} - the expression IS the length of a string;
     *       the bound is a count of ELEMENTS and the element size of the
     *       source turns it into bytes (R424).</li>
     *   <li>{@code size = K * X} and {@code size = X * K} - the multiplier
     *       is the element size the program wrote down
     *       ({@code sizeof(char)}), so it carries the conversion and no
     *       second one is applied.</li>
     * </ul>
     *
     * <p>Everything else - a subtraction (it can underflow), a division, a
     * length the tracker does not know - is no bound at all, and a bound
     * that is not an upper bound is worse than no bound.</p>
     *
     * @param fn           the function the size argument sits in
     * @param sizeOp       the size argument
     * @param sbt          the string bound tracker of the function
     * @param srcElemBytes the element size of the copy's source
     * @return the bound in bytes, or 0 when the size is not known
     */
    public static long upperBoundBytes(TacFunction fn, TacOperand sizeOp,
                                        StringBoundTracker sbt, int srcElemBytes) {
        if (sizeOp instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            return 0L;
        }
        if (!(sizeOp instanceof TacOperand.TacVar tv)) return 0L;
        // The size IS the length of a string.
        long len = lengthBoundOf(tv, sbt);
        if (len != StringBoundTracker.UNKNOWN_BOUND) {
            // R424: the tracker's bound is a count of ELEMENTS, the size of
            // a copy is a count of BYTES.
            return len * Math.max(1, srcElemBytes);
        }
        // The size is a binary expression over a length.
        TacInstruction.BinaryOp binop = findBinaryOpByTarget(fn, tv);
        if (binop == null) return 0L;
        if (binop.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MULT) {
            Long k = constantOfOperand(binop.left());
            if (k != null) {
                long l = lengthBoundOf(binop.right(), sbt);
                return l == StringBoundTracker.UNKNOWN_BOUND ? 0L : k * l;
            }
            Long k2 = constantOfOperand(binop.right());
            if (k2 != null) {
                long l = lengthBoundOf(binop.left(), sbt);
                return l == StringBoundTracker.UNKNOWN_BOUND ? 0L : k2 * l;
            }
        }
        return 0L;
    }

    /**
     * The bound on the length of the string the operand measures, or
     * {@link StringBoundTracker#UNKNOWN_BOUND}.
     */
    private static long lengthBoundOf(TacOperand op, StringBoundTracker sbt) {
        if (sbt == null) return StringBoundTracker.UNKNOWN_BOUND;
        long b = sbt.strlenBoundOf(op);
        if (b == StringBoundTracker.UNKNOWN_BOUND) {
            b = sbt.wcslenBoundOf(op);
        }
        return b;
    }

    /**
     * The numeric value of an operand, when it is a literal.
     */
    private static Long constantOfOperand(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
        }
        return null;
    }

    /**
     * The single BinaryOp that defines {@code v} in {@code fn}.
     *
     * <p>A cheap single-pass scan: the size argument of a copy is defined
     * right before the call, which is what the TAC builder produces for
     * {@code (strlen(src) + 1) * sizeof(char)}.</p>
     */
    private static TacInstruction.BinaryOp findBinaryOpByTarget(
            TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return bo;
                }
            }
        }
        return null;
    }
}
