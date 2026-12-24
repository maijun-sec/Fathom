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
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

import org.junit.jupiter.api.Test;

/**
 * R129: verifies that {@link DeclarationTranslator} wraps the
 * base decl-spec type with any pointer/reference/array
 * operators carried by the declarator, so a function declared
 * {@code void *foo(void)} has a return type of
 * {@code TacType.Pointer(Void)} (not bare {@code TacType.Void}),
 * and a parameter declared {@code int *p} has a type of
 * {@code TacType.Pointer(int)} (not bare {@code int}).
 *
 * <p>Pre-R129, the build materialised the return type from the
 * declarator's {@code IASTDeclSpecifier} only, dropping the
 * declarator's pointer/reference/array modifiers. That made
 * {@code void *foo()} look like {@code void foo()} to
 * {@code UnusedValueChecker.isVoidCallee}, which incorrectly
 * suppressed the discarded-pointer-return warning. R129 fixes
 * the build by routing the decl-spec type through
 * {@link DeclaratorTranslator#wrapType}, which already knows
 * how to handle the standard set of pointer/reference/array
 * operators.</p>
 */
class R129DeclaratorWrapTest {

    private static TacFunction parse(String src, String fnName) {
        String wrapped = "void __test(void) { }\n" + src;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(wrapped));
        for (TacFunction f : prog.functions()) {
            if (f.name() != null && f.name().equals(fnName)) return f;
        }
        throw new AssertionError("function " + fnName + " not found in:\n" + src);
    }

    @Test
    void voidFunctionReturnTypeIsVoid() {
        // Sanity check that the simple case is still
        // TacType.Void() — R129 must not regress R128's
        // type-based void check.
        TacFunction f = parse("void do_nothing(void) { }", "do_nothing");
        assertTrue(f.returnType() instanceof TacType.Void,
                "R129: void return type must remain TacType.Void, got "
                        + f.returnType());
    }

    @Test
    void voidPointerFunctionReturnTypeIsPointerToVoid() {
        // Headline fix: `void *foo()` was TacType.Void() pre-R129
        // (declarator's `*` dropped). Post-R129 it is
        // TacType.Pointer(TacType.Void).
        TacFunction f = parse("void *alloc_buffer(void) { return 0; }",
                "alloc_buffer");
        assertNotNull(f.returnType(),
                "R129: void* return type must not be null");
        assertTrue(f.returnType() instanceof TacType.Pointer,
                "R129: void* return type must be TacType.Pointer, got "
                        + f.returnType());
        TacType.Pointer p = (TacType.Pointer) f.returnType();
        assertTrue(p.pointee() instanceof TacType.Void,
                "R129: void* pointee must be TacType.Void, got " + p.pointee());
    }

    @Test
    void intPointerFunctionReturnTypeIsPointerToInt() {
        // Same fix on a non-void base. `int *foo()` is
        // TacType.Pointer(int) (not TacType.Primitive(INT,4)).
        TacFunction f = parse("int *get_int_ptr(void) { return 0; }",
                "get_int_ptr");
        assertTrue(f.returnType() instanceof TacType.Pointer,
                "R129: int* return type must be TacType.Pointer, got "
                        + f.returnType());
        TacType.Pointer p = (TacType.Pointer) f.returnType();
        assertTrue(p.pointee() instanceof TacType.Primitive,
                "R129: int* pointee must be TacType.Primitive, got " + p.pointee());
        TacType.Primitive prim = (TacType.Primitive) p.pointee();
        assertEquals(TacType.PrimitiveKind.INT, prim.kind(),
                "R129: int* pointee kind must be INT");
    }

    @Test
    void charArrayParameterIsArrayOfChar() {
        // Parameter side: `char buf[10]` should be
        // TacType.Array(TacType.Primitive(CHAR,1), 10) not
        // bare TacType.Primitive(CHAR,1).
        TacFunction f = parse("void f(char buf[10]) { }", "f");
        assertEquals(1, f.parameters().size(),
                "R129: function f should have one parameter");
        TacType ptype = f.parameters().get(0).type();
        assertNotNull(ptype, "R129: char[10] parameter type must not be null");
        assertTrue(ptype instanceof TacType.Array,
                "R129: char[10] parameter must be TacType.Array, got " + ptype);
        TacType.Array arr = (TacType.Array) ptype;
        assertEquals(10L, arr.length(),
                "R129: char[10] length must be 10, got " + arr.length());
        assertTrue(arr.element() instanceof TacType.Primitive,
                "R129: char[10] element must be TacType.Primitive, got "
                        + arr.element());
    }

    @Test
    void intPointerParameterIsPointerToInt() {
        // Parameter side: `int *p` should be TacType.Pointer(int)
        // not bare TacType.Primitive(INT,4).
        TacFunction f = parse("void f(int *p) { }", "f");
        TacType ptype = f.parameters().get(0).type();
        assertTrue(ptype instanceof TacType.Pointer,
                "R129: int* parameter must be TacType.Pointer, got " + ptype);
        TacType.Pointer p = (TacType.Pointer) ptype;
        assertTrue(p.pointee() instanceof TacType.Primitive,
                "R129: int* pointee must be TacType.Primitive, got " + p.pointee());
    }

    @Test
    void plainIntParameterStaysPrimitive() {
        // Regression guard: ordinary `int x` parameter must
        // remain TacType.Primitive(INT,4) — DeclaratorTranslator
        // must not over-wrap into TacType.Function.
        TacFunction f = parse("void f(int x) { }", "f");
        TacType ptype = f.parameters().get(0).type();
        assertTrue(ptype instanceof TacType.Primitive,
                "R129: int parameter must remain TacType.Primitive, got "
                        + ptype);
        TacType.Primitive prim = (TacType.Primitive) ptype;
        assertEquals(TacType.PrimitiveKind.INT, prim.kind());
    }

    @Test
    void cxxReferenceReturnTypeIsReference() {
        // C++ reference: `int &foo()` is TacType.Reference(int).
        // C++ only, but the translator should handle it (it's
        // already in DeclaratorTranslator.wrapType).
        TacFunction f = parse("int &get_ref(int &x) { return x; }", "get_ref");
        assertTrue(f.returnType() instanceof TacType.Reference,
                "R129: int& return type must be TacType.Reference, got "
                        + f.returnType());
        TacType paramType = f.parameters().get(0).type();
        assertTrue(paramType instanceof TacType.Reference,
                "R129: int& parameter must be TacType.Reference, got "
                        + paramType);
    }
}
