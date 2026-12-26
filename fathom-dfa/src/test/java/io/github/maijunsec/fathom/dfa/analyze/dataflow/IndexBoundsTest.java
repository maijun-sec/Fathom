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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R338: the shared reader that answers "is this array index provably
 * inside the array?".
 *
 * <p>The three narrow out-of-bounds rules ask that question; this test
 * asks the reader itself, so a change in the reader is visible without
 * going through a checker.</p>
 */
public class IndexBoundsTest {

    /** One array access of a function. */
    private record Access(TacBasicBlock block, TacOperand index, TacOperand base) { }

    @Test
    @DisplayName("the constant index of an earlier block is the index's value")
    void theConstantIndexOfAnEarlierBlock() {
        TacFunction fn = functionOf(
                "void f(void) {\n"
                + "  int data = 7;\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        assertEquals(10L, bounds.elementCount(access.base()));
        assertEquals(7L, bounds.constantIndex(access.index()));
        assertTrue(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "the constant 7 fits into the ten-element buffer");
    }

    @Test
    @DisplayName("a constant index that does not fit is not in bounds")
    void aConstantIndexThatDoesNotFit() {
        TacFunction fn = functionOf(
                "void f(void) {\n"
                + "  int data = 20;\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        assertEquals(20L, bounds.constantIndex(access.index()));
        assertFalse(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "the constant 20 does not fit into the ten-element buffer");
    }

    @Test
    @DisplayName("the short-circuit && bounds the index from above")
    void theShortCircuitAndBoundsTheIndex() {
        TacFunction fn = functionOf(
                "extern int atoi(const char *s);\n"
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0 && data < 10) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        IndexBounds.Bounds b = bounds.boundsAt(access.block(),
                (TacOperand.TacVar) access.index());
        assertNotNull(b, "the path condition bounds the index");
        assertEquals(0L, b.lower());
        assertEquals(9L, b.upper());
        assertTrue(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "0 <= data < 10 fits into the ten-element buffer");
    }

    @Test
    @DisplayName("a lower bound alone does not make the index fit")
    void aLowerBoundAloneDoesNotFit() {
        TacFunction fn = functionOf(
                "extern int atoi(const char *s);\n"
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        IndexBounds.Bounds b = bounds.boundsAt(access.block(),
                (TacOperand.TacVar) access.index());
        assertNotNull(b, "the path condition bounds the index from below");
        assertEquals(0L, b.lower());
        assertNull(b.upper(), "nothing bounds the index from above");
        assertFalse(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "a lower bound alone does not make the index fit");
    }

    @Test
    @DisplayName("the other side of the guard carries the negated facts")
    void theOtherSideOfTheGuard() {
        TacFunction fn = functionOf(
                "extern int atoi(const char *s);\n"
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data < 0) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        IndexBounds.Bounds b = bounds.boundsAt(access.block(),
                (TacOperand.TacVar) access.index());
        assertNotNull(b, "the path condition bounds the index from above");
        assertEquals(-1L, b.upper(), "data < 0 means the index is below zero");
        assertFalse(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "a negative index does not fit");
    }

    @Test
    @DisplayName("two facts that bound the index from above meet without losing the lower end")
    void twoUpperBoundsMeet() {
        // R452: the reader combines two fact sets with "the tighter bound
        // wins", and a fact set that bounds the index only from ABOVE has
        // no lower bound at all.  The combination used to run through a
        // conditional expression over a boxed and an unboxed number, so
        // the missing end was UNBOXED - and unboxing a missing bound
        // throws instead of answering "no bound".
        //
        // The whole fact set of the function was lost with it: the reader
        // is asked for the bounds of every access, so one throw took the
        // access with it - and with the access the finding that was on it.
        TacFunction fn = functionOf(
                "extern int atoi(const char *s);\n"
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data < 5) {\n"
                + "    if (data < 8) {\n"
                + "      int value = buffer[data];\n"
                + "      (void)value;\n"
                + "    }\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        IndexBounds.Bounds b = bounds.boundsAt(access.block(),
                (TacOperand.TacVar) access.index());
        assertNotNull(b, "the path condition bounds the index");
        assertNull(b.lower(), "nothing bounds the index from below");
        assertEquals(4L, b.upper(),
                "the tighter of the two upper bounds wins");
    }

    @Test
    @DisplayName("an array whose length is unknown proves nothing")
    void anArrayWithoutAKnownLength() {
        TacFunction fn = functionOf(
                "extern int atoi(const char *s);\n"
                + "void g(int *buffer);\n"
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int *buffer = 0;\n"
                + "  if (data >= 0 && data < 10) {\n"
                + "    int value = buffer[data];\n"
                + "    (void)value;\n"
                + "  }\n"
                + "}\n", "f");
        IndexBounds bounds = IndexBounds.forFunction(fn);
        Access access = firstAccess(fn);
        assertNotNull(access);
        assertNull(bounds.elementCount(access.base()),
                "the buffer is a pointer, its length is not a constant");
        assertFalse(bounds.provenInBounds(access.index(), access.base(), access.block()),
                "without the array's length nothing is proven");
    }

    /** The function of that name in the program, or null. */
    private static TacFunction functionOf(String source, String name) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        for (TacFunction fn : prog.functions()) {
            if (fn.name().equals(name)) {
                return fn;
            }
        }
        return null;
    }

    /** The first array access of the function, or null. */
    private static Access firstAccess(TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.GetElementPtr gep) {
                    if (gep.indices() != null && !gep.indices().isEmpty()) {
                        return new Access(block, gep.indices().get(0), gep.base());
                    }
                }
                if (ins instanceof TacInstruction.ArrayLoad al) {
                    return new Access(block, al.index(), al.base());
                }
            }
        }
        return null;
    }
}
