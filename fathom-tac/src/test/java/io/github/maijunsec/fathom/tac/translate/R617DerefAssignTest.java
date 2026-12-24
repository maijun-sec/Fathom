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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R617 — {@code *p = v} writes through the pointer.
 *
 * <p>The left-hand side of an assignment was translated with the
 * <em>right-hand-side</em> translation, which for a dereference produces a
 * load.  The store therefore went one level too deep:</p>
 *
 * <pre>
 *   old: deref_0 = *(p_0);  *(deref_assign_0) = v_0
 *   new: *(p_0) = v_0
 * </pre>
 *
 * <p>Besides being wrong, the old shape hid the write from the
 * cross-function summaries: they could only see the intermediate
 * {@code deref_assign} name, so recovering the pointer that was written
 * through needed a points-to step that did not exist.  With the fix the
 * summary names the pointer itself.</p>
 */
class R617DerefAssignTest {

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
    }

    private static TacFunction function(TacProgram prog, String name) {
        for (TacFunction fn : prog.functions()) {
            if (name.equals(fn.name())) {
                return fn;
            }
        }
        return null;
    }

    private static List<TacInstruction> instructions(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            out.addAll(b.instructions());
        }
        return out;
    }

    /** The stores of a function, in program order. */
    private static List<TacInstruction.Store> stores(TacFunction fn) {
        List<TacInstruction.Store> out = new ArrayList<>();
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Store s) {
                out.add(s);
            }
        }
        return out;
    }

    private static String name(TacOperand op) {
        if (op instanceof TacOperand.TacVar v) {
            return v.name();
        }
        return String.valueOf(op);
    }

    @Test
    void theStoreGoesThroughThePointerItself() {
        TacProgram prog = build("void write_through(int *p, int v) {\n"
                + "    *p = v;\n"
                + "}\n");
        TacFunction fn = function(prog, "write_through");
        assertNotNull(fn, "write_through not found");

        List<TacInstruction.Store> st = stores(fn);
        assertEquals(1, st.size(), "expected exactly one store, got " + st.size());
        assertEquals("p", name(st.get(0).address()),
                "the store must go through the pointer, not through a loaded value");

        // The old shape loaded through the pointer and stored into the
        // loaded value; that load must be gone.
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Load l) {
                assertFalse(name(l.address()).startsWith("deref"),
                        "the assignment must not load through the pointer: " + l);
            }
        }
    }

    @Test
    void noDerefIntermediateIsProduced() {
        TacProgram prog = build("void write_through(int *p, int v) {\n"
                + "    *p = v;\n"
                + "}\n");
        TacFunction fn = function(prog, "write_through");
        assertNotNull(fn);
        for (TacInstruction ins : instructions(fn)) {
            String text = ins.toString();
            assertFalse(text.contains("deref_assign"),
                    "the deref_assign intermediate must be gone: " + text);
        }
    }

    @Test
    void theReadSideStillLoads() {
        TacProgram prog = build("int read_through(const int *p) {\n"
                + "    return *p;\n"
                + "}\n");
        TacFunction fn = function(prog, "read_through");
        assertNotNull(fn, "read_through not found");
        boolean sawLoad = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Load l && "p".equals(name(l.address()))) {
                sawLoad = true;
            }
        }
        assertTrue(sawLoad, "the read side must still load through the pointer");
    }

    @Test
    void theFieldAndArrayWritesAreUnchanged() {
        // `p->x = v` and `a[i] = v` have their own lowering; the fix must
        // not disturb them.
        TacProgram prog = build("struct pair { int x; int y; };\n"
                + "void write_field(struct pair *p, int v) {\n"
                + "    p->x = v;\n"
                + "}\n"
                + "void write_elem(int a[], int i, int v) {\n"
                + "    a[i] = v;\n"
                + "}\n");

        TacFunction field = function(prog, "write_field");
        assertNotNull(field, "write_field not found");
        assertEquals(1, stores(field).size(), "the field write must store once");
        assertEquals("p", name(stores(field).get(0).address()),
                "the field write stores back through the pointer");

        TacFunction elem = function(prog, "write_elem");
        assertNotNull(elem, "write_elem not found");
        assertEquals(1, stores(elem).size(), "the element write must store once");
        assertTrue(name(stores(elem).get(0).address()).startsWith("gep"),
                "the element write stores through the gep, got "
                        + name(stores(elem).get(0).address()));
    }

    @Test
    void aWriteThroughALocalPointerStillStoresThroughIt() {
        // `int *q = out; *q = v;` — the pointer is a local, and the store
        // must still go through it (and not through the value it holds).
        TacProgram prog = build("void write_via_local(int *out, int v) {\n"
                + "    int *q = out;\n"
                + "    *q = v;\n"
                + "}\n");
        TacFunction fn = function(prog, "write_via_local");
        assertNotNull(fn, "write_via_local not found");
        List<TacInstruction.Store> st = stores(fn);
        assertEquals(1, st.size(), "expected one store, got " + st.size());
        assertEquals("q", name(st.get(0).address()),
                "the store must go through the local pointer");
    }
}
