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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R607 — address-of as a first-class value.
 *
 * <p>Before R607 the TAC lowered {@code &x} to the <em>string literal</em>
 * {@code "&x"}. Three things were wrong with that:</p>
 *
 * <ol>
 *   <li>an address was indistinguishable from a real string constant, so
 *       eight downstream sites in {@code fathom-dfa} each re-parsed the
 *       {@code "&"} prefix by hand — with three different rules;</li>
 *   <li>the address of anything but a bare identifier degraded to the
 *       useless literal {@code "&?"}: {@code &s.field} and {@code &arr[3]}
 *       both lost the object they designate;</li>
 *   <li>a cast of an address ({@code (char *)&data}) was
 *       indistinguishable from a cast of a string.</li>
 * </ol>
 *
 * <p>R607 lowers the address to a {@link TacOperand.TacConst} carrying an
 * {@link TacOperand.AddressOf}, which names the root object and the member
 * path inside it.</p>
 */
class R607AddressOfTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    /** Every address-of constant in the program, in program order. */
    private static List<TacOperand.AddressOf> addresses(TacProgram prog) {
        List<TacOperand.AddressOf> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    TacOperand.AddressOf a = addressOf(ins);
                    if (a != null) out.add(a);
                }
            }
        }
        return out;
    }

    /** The address-of payload of an instruction, when it carries one. */
    private static TacOperand.AddressOf addressOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Call c) {
            return firstAddress(c.arguments());
        }
        if (ins instanceof TacInstruction.Return r) {
            return TacAddresses.addressOf(r.value());
        }
        if (ins instanceof TacInstruction.Assign a) {
            return TacAddresses.addressOf(a.source());
        }
        return null;
    }

    private static TacOperand.AddressOf firstAddress(List<TacOperand> ops) {
        for (TacOperand op : ops) {
            TacOperand.AddressOf a = TacAddresses.addressOf(op);
            if (a != null) return a;
        }
        return null;
    }

    @Test
    void addressOfNamedVariableNamesTheVariable() {
        TacProgram prog = build(
                "extern int fscanf(void *, const char *, ...);\n"
              + "void bad(void) {\n"
              + "    int data = 0;\n"
              + "    fscanf(0, \"%d\", &data);\n"
              + "}\n");
        List<TacOperand.AddressOf> addrs = addresses(prog);
        assertEquals(1, addrs.size(),
                "expected exactly one address-of constant, got " + addrs);
        assertEquals("data", addrs.get(0).baseName());
        assertEquals("", addrs.get(0).memberPath());
        assertEquals("data", addrs.get(0).designatedVariable());
    }

    @Test
    void addressOfIsNotAStringLiteralAnyMore() {
        TacProgram prog = build(
                "extern int fscanf(void *, const char *, ...);\n"
              + "void bad(void) { int data = 0; fscanf(0, \"%d\", &data); }\n");
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    for (TacOperand arg : c.arguments()) {
                        if (arg instanceof TacOperand.TacConst cn
                                && cn.value() instanceof String s) {
                            assertTrue(!s.startsWith("&"),
                                    "the address must not be a string literal, got " + s);
                        }
                    }
                }
            }
        }
    }

    @Test
    void addressOfStructFieldKeepsRootAndPath() {
        TacProgram prog = build(
                "struct S { int a; int b; };\n"
              + "extern void fill(int *);\n"
              + "void bad(struct S *s) { fill(&s->a); }\n");
        List<TacOperand.AddressOf> addrs = addresses(prog);
        assertEquals(1, addrs.size(),
                "expected exactly one address-of constant, got " + addrs);
        assertEquals("s", addrs.get(0).baseName());
        assertEquals(".a", addrs.get(0).memberPath());
        // A field designates the FIELD, not the whole struct — otherwise
        // tainting the address would taint every unrelated field too.
        assertEquals("s.a", addrs.get(0).designatedVariable());
        assertEquals("s", addrs.get(0).baseName());
    }

    @Test
    void addressOfArrayElementKeepsTheArrayAsTheDesignatedVariable() {
        TacProgram prog = build(
                "extern void fill(int *);\n"
              + "void bad(int arr[10]) { fill(&arr[3]); }\n");
        List<TacOperand.AddressOf> addrs = addresses(prog);
        assertEquals(1, addrs.size(),
                "expected exactly one address-of constant, got " + addrs);
        assertEquals("arr", addrs.get(0).baseName());
        assertEquals("[3]", addrs.get(0).memberPath());
        // An array element designates the ARRAY: the buffer is the unit
        // the array analyses reason about.
        assertEquals("arr", addrs.get(0).designatedVariable());
    }

    @Test
    void addressOfDereferenceCollapsesToThePointer() {
        // &*p is p — the deref cancels the address-of, so no address
        // constant may be produced.
        TacProgram prog = build(
                "extern void fill(int *);\n"
              + "void bad(int *p) { fill(&*p); }\n");
        assertTrue(addresses(prog).isEmpty(),
                "&*p must collapse to p, got " + addresses(prog));
    }

    @Test
    void legacyStringAddressIsStillRecognised() {
        // Hand-written IR and TAC text produced by older versions still
        // use the "&name" string form; the recogniser must keep
        // reading it.
        TacOperand legacy = new TacOperand.TacConst("&data", null);
        assertTrue(TacAddresses.isAddressOf(legacy));
        assertEquals("data", TacAddresses.designatedVariable(legacy));
        assertEquals("data", TacAddresses.rootVariable(legacy));

        TacOperand legacyIndexed = new TacOperand.TacConst("&data[0]", null);
        assertEquals("data", TacAddresses.designatedVariable(legacyIndexed));

        TacOperand legacyField = new TacOperand.TacConst("&obj.field", null);
        assertEquals("obj", TacAddresses.rootVariable(legacyField));
    }

    @Test
    void nonAddressConstantsAreNotAddresses() {
        assertNull(TacAddresses.addressOf(new TacOperand.TacConst("data", null)));
        assertNull(TacAddresses.designatedVariable(new TacOperand.TacConst("%d", null)));
        assertNull(TacAddresses.designatedVariable(new TacOperand.TacConst(3L, null)));
        assertNotNull(new TacOperand.AddressOf("data", ""));
    }
}
