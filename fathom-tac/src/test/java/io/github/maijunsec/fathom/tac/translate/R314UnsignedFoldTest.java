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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R314 — a folded expression has to be read in the domain of its result
 * type.
 *
 * <p>The front end folds an arithmetic expression of two literals at
 * translation time, and the fold ran in an infinite-precision signed
 * domain: {@code 0u - 1u} came out as {@code -1}.  An unsigned result
 * has a defined value, and that value is not the signed one — in C,
 * {@code 0u - 1u} is 4294967295.  The wrong constant is not a cosmetic
 * difference: it is the difference between a length that is huge and a
 * length that is negative, and a negative length is the shape a buffer
 * overflow hides behind.</p>
 *
 * <p>The reader is {@link io.github.maijunsec.fathom.tac.ir.ConstDomain} — the same one
 * the checkers use to read a recorded constant in the domain of its
 * type.  Two readers of one shape drift apart, and the drift shows up
 * as a flow that is silent on one side and reported on the other.</p>
 */
class R314UnsignedFoldTest {

    private static TacProgram build(String source) {
        return io.github.maijunsec.fathom.tac.TacTestSupport.build(source);
    }

    private static TacFunction fn(TacProgram prog, String name) {
        return prog.functions().stream()
                .filter(f -> name.equals(f.name()))
                .findFirst().orElseThrow(
                        () -> new AssertionError("no function '" + name + "' in " + prog.functions()));
    }

    /** The value the function assigns to the variable of that name. */
    private static TacOperand assignedValue(TacFunction f, String varName) {
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (!(ins instanceof TacInstruction.Assign a)) continue;
                if (!(a.target() instanceof TacOperand.TacVar tv)) continue;
                if (!tv.name().equals(varName)) continue;
                return a.source();
            }
        }
        return null;
    }

    /** The literal the variable was assigned, as an unsigned count. */
    private static String assignedUnsigned(TacFunction f, String varName) {
        TacOperand src = assignedValue(f, varName);
        assertNotNull(src, "the function must assign '" + varName + "'");
        TacOperand.TacConst c = assertInstanceOf(TacOperand.TacConst.class, src,
                "'" + varName + "' must be assigned a literal, got " + src);
        return Long.toUnsignedString(((Number) c.value()).longValue());
    }

    /** The literal the variable was assigned, as a signed number. */
    private static long assignedSigned(TacFunction f, String varName) {
        TacOperand src = assignedValue(f, varName);
        assertNotNull(src, "the function must assign '" + varName + "'");
        TacOperand.TacConst c = assertInstanceOf(TacOperand.TacConst.class, src,
                "'" + varName + "' must be assigned a literal, got " + src);
        return ((Number) c.value()).longValue();
    }

    @Test
    void anUnsignedSubtractionWrapsIntoTheUnsignedDomain() {
        TacProgram prog = build(
                "unsigned int length = 0u - 1u;\n");
        assertEquals("4294967295", assignedUnsigned(fn(prog, "__test"), "length"),
                "0u - 1u is 4294967295, not -1");
    }

    @Test
    void anUnsignedSubtractionThatWrapsCarriesTheWrappedValue() {
        TacProgram prog = build(
                "unsigned int length = 4u - 6u;\n");
        assertEquals("4294967294", assignedUnsigned(fn(prog, "__test"), "length"),
                "4u - 6u is 4294967294, not -2");
    }

    @Test
    void anUnsignedLongSubtractionWrapsIntoTheUnsignedDomain() {
        TacProgram prog = build(
                "unsigned long length = 0UL - 1UL;\n");
        assertEquals("18446744073709551615", assignedUnsigned(fn(prog, "__test"), "length"),
                "0UL - 1UL is 18446744073709551615, not -1");
    }

    @Test
    void aSignedSubtractionKeepsItsSignedValue() {
        // A signed overflow is undefined behaviour, and the fold does
        // not claim a precision the language does not give: the value
        // stays the one the signed arithmetic produced.
        TacProgram prog = build(
                "int length = 0 - 1;\n");
        assertEquals(-1L, assignedSigned(fn(prog, "__test"), "length"),
                "0 - 1 is -1");
    }

    @Test
    void anUnsignedAdditionThatDoesNotWrapKeepsItsValue() {
        TacProgram prog = build(
                "unsigned int length = 4u + 6u;\n");
        assertEquals("10", assignedUnsigned(fn(prog, "__test"), "length"),
                "4u + 6u is 10");
    }

    @Test
    void aSignedAdditionThatOverflowsKeepsItsValue() {
        TacProgram prog = build(
                "int length = 2147483647 + 1;\n");
        assertEquals(2147483648L, assignedSigned(fn(prog, "__test"), "length"),
                "a signed overflow stays the value the arithmetic produced");
    }
}
