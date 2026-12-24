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

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-20 (2026-08-12): unit tests for
 * {@link BufferSizeComputer}.
 */
public class R46020BufferSizeComputerTest {

    @Test
    void allocaChar100HasSize100() throws Exception {
        String src = ""
                + "void f() {\n"
                + "    char buf[100];\n"
                + "    buf[0] = 'a';\n"
                + "}\n";
        runAndCheck(src, "buf", 100L,
                "char[100] → size 100");
    }

    @Test
    void allocaInt10HasSize40() throws Exception {
        String src = ""
                + "void f() {\n"
                + "    int arr[10];\n"
                + "    arr[0] = 0;\n"
                + "}\n";
        runAndCheck(src, "arr", 40L,
                "int[10] → size 40 (10 * 4 bytes)");
    }

    @Test
    void unknownByDefault() throws Exception {
        String src = ""
                + "void f() {\n"
                + "    int x;\n"
                + "    x = 0;\n"
                + "}\n";
        BufferSizeSummary s = runAndGet(src);
        assertFalse(s.sizeOf("x").known,
                "non-alloca var is unknown");
    }

    private static void runAndCheck(String src, String varName,
                                     long expectedBytes, String label) {
        BufferSizeSummary s = runAndGet(src);
        assertTrue(s.sizeOf(varName).known, label);
        assertEquals(expectedBytes, s.sizeOf(varName).bytes,
                label);
    }

    private static BufferSizeSummary runAndGet(String src) {
        try {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            store.register(prog, "test.c");
            new GlobalCallGraphBuilder(store).build();
            TacFunction fn = null;
            for (TacFunction f : prog.functions()) {
                if ("f".equals(f.name())) { fn = f; break; }
            }
            if (fn == null) return new BufferSizeSummary();
            return BufferSizeComputer.compute(fn);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
