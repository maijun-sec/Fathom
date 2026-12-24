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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R334: the shared reader for the base of an address.
 *
 * <p>An element read lowers to a step plus a load, and the load's
 * address is the step's RESULT - but the pointer the program checked
 * is the step's BASE.  The reader answers that one question; the two
 * null checkers ask their own question about the answer.</p>
 */
class AddressBasesTest {

    private static TacProgram programOf(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    /** The function of a one-function program. */
    private static TacFunction functionOf(String src) {
        TacProgram prog = programOf(src);
        assertEquals(1, prog.functions().size(),
                "the snippet should have exactly one function");
        return prog.functions().get(0);
    }

    /** The address of the first load of the function. */
    private static TacOperand firstLoadAddress(TacFunction fn) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Load ld) {
                    return ld.address();
                }
            }
        }
        throw new AssertionError("the function has no load");
    }

    @Test
    void elementReadGoesThroughItsBase() {
        TacFunction fn = functionOf(
                "void f(void) {\n  char *data = NULL;\n  char c = data[0];\n}\n");
        TacOperand addr = firstLoadAddress(fn);
        TacOperand through = AddressBases.pointerThrough(fn, addr);
        assertTrue(through instanceof TacOperand.TacVar,
                "the base should be a variable, got " + through);
        String name = ((TacOperand.TacVar) through).name();
        assertTrue(name.startsWith("data"),
                "the read should go through data, got " + name);
        assertFalse(AddressBases.isObjectBase(through),
                "a pointer is not an object");
    }

    @Test
    void pointerArithmeticGoesThroughItsBase() {
        // `*(data + 1)` lowers to a BinaryOp instead of a GetElementPtr.
        TacFunction fn = functionOf(
                "void f(void) {\n  char *data = NULL;\n  char c = *(data + 1);\n}\n");
        TacOperand addr = firstLoadAddress(fn);
        TacOperand through = AddressBases.pointerThrough(fn, addr);
        assertTrue(through instanceof TacOperand.TacVar,
                "the base should be a variable, got " + through);
        String name = ((TacOperand.TacVar) through).name();
        assertTrue(name.startsWith("data"),
                "the read should go through data, got " + name);
    }

    @Test
    void theElementOfAnObjectIsNotAPointer() {
        // The address of an element of an object is inside the object,
        // so it cannot be null - the reader has to say so.
        TacFunction fn = functionOf(
                "void f(void) {\n  char arr[4];\n  char c = arr[0];\n}\n");
        TacOperand addr = firstLoadAddress(fn);
        TacOperand through = AddressBases.pointerThrough(fn, addr);
        assertTrue(AddressBases.isObjectBase(through),
                "the base of an element read of an array is the array: " + through);
    }

    @Test
    void aPlainPointerIsItsOwnBase() {
        // `*p` - the address is the pointer itself, so the reader
        // returns it unchanged.
        TacFunction fn = functionOf(
                "void f(char *p) {\n  char c = *p;\n}\n");
        TacOperand addr = firstLoadAddress(fn);
        TacOperand through = AddressBases.pointerThrough(fn, addr);
        assertEquals(addr, through,
                "a pointer that is not built from a pointer is its own base");
    }
}
