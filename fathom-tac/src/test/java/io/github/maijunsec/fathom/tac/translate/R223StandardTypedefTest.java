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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R223: C / C++ standard-library typedef recognition.
 *
 * <p>Without the {@code STANDARD_TYPEDEFS} map in
 * {@link DeclSpecTranslator}, the parser materialises
 * {@code size_t s} as {@code Primitive(INT, 4)} (signed int).
 * This test pins the LP64 conventions that the new map
 * enforces:</p>
 *
 * <ul>
 *   <li>{@code size_t}, {@code __SIZE_TYPE__}, {@code rsize_t}
 *       → {@code Primitive(ULONG, 8)}</li>
 *   <li>{@code ssize_t}, {@code __SSIZE_TYPE__},
 *       {@code ptrdiff_t}, {@code __PTRDIFF_TYPE__},
 *       {@code intptr_t}, {@code __INTPTR_TYPE__}
 *       → {@code Primitive(LONG, 8)}</li>
 *   <li>{@code uintptr_t}, {@code __UINTPTR_TYPE__}
 *       → {@code Primitive(ULONG, 8)}</li>
 * </ul>
 *
 * <p>Tested through the end-to-end {@link TacDemo} so any
 * regression in the macro pipeline, type resolver, or
 * declarator wrapping is caught at the same place.</p>
 */
class R223StandardTypedefTest {

    /** Find the unique {@code BinaryOp(SUB, _, _)} in {@code fn}'s first block. */
    private static TacInstruction.BinaryOp findSub(TacFunction fn) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo) return bo;
            }
        }
        return null;
    }

    private static TacType typeOf(TacOperand op) {
        return (op instanceof TacOperand.TacVar tv) ? tv.type() : null;
    }

    private static void assertSubTypedef(String src, String typedefName, TacType.PrimitiveKind expectedKind) {
        TacProgram prog = TacDemo.translate(src);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function for " + typedefName);
        TacFunction fn = prog.functions().get(0);
        TacInstruction.BinaryOp bo = findSub(fn);
        assertNotNull(bo, "expected BinaryOp(SUB) in " + typedefName);
        TacType tType = typeOf(bo.target());
        assertTrue(tType instanceof TacType.Primitive,
                typedefName + " BinaryOp target should be Primitive, got " + tType);
        assertEquals(expectedKind, ((TacType.Primitive) tType).kind(),
                typedefName + " BinaryOp target kind mismatch");
    }

    // ───────────────────────── size_t family (unsigned long) ─────────────────────────

    @Test void size_t()                  { assertSubTypedef("size_t a(size_t s) { return s - 1; }",
                                                              "size_t", TacType.PrimitiveKind.ULONG); }
    @Test void rsize_t()                 { assertSubTypedef("rsize_t a(rsize_t s) { return s - 1; }",
                                                              "rsize_t", TacType.PrimitiveKind.ULONG); }
    @Test void gcc_SIZE_TYPE()           { assertSubTypedef("__SIZE_TYPE__ a(__SIZE_TYPE__ s) { return s - 1; }",
                                                              "__SIZE_TYPE__", TacType.PrimitiveKind.ULONG); }
    @Test void uintptr_t()               { assertSubTypedef("uintptr_t a(uintptr_t s) { return s - 1; }",
                                                              "uintptr_t", TacType.PrimitiveKind.ULONG); }
    @Test void gcc_UINTPTR_TYPE()        { assertSubTypedef("__UINTPTR_TYPE__ a(__UINTPTR_TYPE__ s) { return s - 1; }",
                                                              "__UINTPTR_TYPE__", TacType.PrimitiveKind.ULONG); }

    // ───────────────────────── signed counterparts (long) ─────────────────────────

    @Test void ssize_t()                 { assertSubTypedef("ssize_t a(ssize_t s) { return s - 1; }",
                                                              "ssize_t", TacType.PrimitiveKind.LONG); }
    @Test void ptrdiff_t()               { assertSubTypedef("ptrdiff_t a(ptrdiff_t s) { return s - 1; }",
                                                              "ptrdiff_t", TacType.PrimitiveKind.LONG); }
    @Test void intptr_t()                { assertSubTypedef("intptr_t a(intptr_t s) { return s - 1; }",
                                                              "intptr_t", TacType.PrimitiveKind.LONG); }
    @Test void gcc_SSIZE_TYPE()          { assertSubTypedef("__SSIZE_TYPE__ a(__SSIZE_TYPE__ s) { return s - 1; }",
                                                              "__SSIZE_TYPE__", TacType.PrimitiveKind.LONG); }
    @Test void gcc_PTRDIFF_TYPE()        { assertSubTypedef("__PTRDIFF_TYPE__ a(__PTRDIFF_TYPE__ s) { return s - 1; }",
                                                              "__PTRDIFF_TYPE__", TacType.PrimitiveKind.LONG); }
    @Test void gcc_INTPTR_TYPE()         { assertSubTypedef("__INTPTR_TYPE__ a(__INTPTR_TYPE__ s) { return s - 1; }",
                                                              "__INTPTR_TYPE__", TacType.PrimitiveKind.LONG); }

    // ───────────────────────── regression: int (not typedef) still works ─────────────────────────

    @Test void plainIntStillInt() {
        assertSubTypedef("int a(int s) { return s - 1; }",
                "int", TacType.PrimitiveKind.INT);
    }
    @Test void longStillLong() {
        assertSubTypedef("long a(long s) { return s - 1; }",
                "long", TacType.PrimitiveKind.LONG);
    }
    @Test void unsignedIntStillUint() {
        assertSubTypedef("unsigned int a(unsigned int s) { return s - 1; }",
                "unsigned int", TacType.PrimitiveKind.UINT);
    }

    // ───────────────────────── size_t sizeBytes = 8 (LP64) ─────────────────────────

    @Test void size_tSizeIs8Bytes() {
        TacProgram prog = TacDemo.translate("size_t a(size_t s) { return s - 1; }");
        TacFunction fn = prog.functions().get(0);
        TacInstruction.BinaryOp bo = findSub(fn);
        TacType tType = typeOf(bo.target());
        assertEquals(8, tType.sizeBytes(), "size_t on LP64 should be 8 bytes");
    }
}
