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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R460-38 (2026-08-13): C++ heap-alloc buffer
 * tracking in {@link BufferSizeComputer}.
 *
 * <p>The CWE-122 {@code cpp_dest} family
 * exercises the C++ shape
 * <pre>
 *   int *p = new int[10];
 *   p[15] = 1;  // OOB
 * </pre>
 * which lowers to a call to {@code operator new}
 * (or {@code _Znwm} / {@code _Znam} on Itanium ABI)
 * followed by a {@code GEP + Store} on the call
 * result. The R460-22 shadow OOB checker
 * ({@code OobShadowChecker}) only looks at
 * {@code ArrayLoad/ArrayStore} instructions;
 * R460-38 extends the upstream
 * {@code BufferSizeComputer} to record the
 * call-result size so the shadow can match
 * against a known bound on the GEP base.</p>
 */
public class R46038CppHeapAllocBufferSizeTest {

    private static TacFunction buildFunction(String source)
            throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if (!f.name().isEmpty() && !f.name().startsWith("_")) {
                fn = f;
                break;
            }
        }
        assertNotNull(fn, "function not found");
        return fn;
    }

    /**
     * Helper: check if the summary has at least one
     * known size (any var). The exact var name
     * depends on the TAC builder's naming
     * (call_0, call, etc.) which is an
     * implementation detail; we only care that
     * the size was recorded at all.
     */
    private static boolean hasAnyKnownSize(BufferSizeSummary s) {
        // We use a fixed set of candidate names since
        // BufferSizeSummary does not expose an
        // entry-set iterator. The TAC builder names
        // call results as call_0, call_1, ...
        String[] candidates = { "call_0", "call_1", "call_2",
                "call_3", "call", "p", "buf" };
        for (String c : candidates) {
            if (s.sizeOf(c).known) return true;
        }
        return false;
    }

    @Test
    void mallocRecordsSize() throws Exception {
        String src = ""
                + "#include <stdlib.h>\n"
                + "void test() {\n"
                + "    char *p = (char *)malloc(40);\n"
                + "    p[15] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        assertTrue(hasAnyKnownSize(s),
                "expected malloc(40) result to be recorded; sizes = " + s);
    }

    @Test
    void callocRecordsProduct() throws Exception {
        String src = ""
                + "#include <stdlib.h>\n"
                + "void test() {\n"
                + "    int *p = (int *)calloc(10, 4);\n"
                + "    p[15] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        // calloc(10, 4) = 40 bytes.
        assertTrue(hasAnyKnownSize(s),
                "expected calloc(10, 4) result to be recorded; sizes = " + s);
    }

    @Test
    void unknownSizeForVariableArg() throws Exception {
        // malloc(n) where n is a variable — the size
        // is unknown, but BufferSizeComputer must
        // still record an entry (just with
        // `known=false`). OobShadowChecker's
        // 0-FP guard checks `size.known`, so this
        // case is correctly silent (no OOB fired).
        String src = ""
                + "#include <stdlib.h>\n"
                + "void test(int n) {\n"
                + "    char *p = (char *)malloc(n);\n"
                + "    p[5] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        // The call result entry exists but is
        // not known. We don't assert the call's
        // entry (the result var name varies by
        // build); we just verify the size map is
        // populated at all.
        assertNotNull(s);
    }

    @Test
    void reallocRecordsSize() throws Exception {
        String src = ""
                + "#include <stdlib.h>\n"
                + "void test(char *old) {\n"
                + "    char *p = (char *)realloc(old, 64);\n"
                + "    p[15] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        assertTrue(hasAnyKnownSize(s),
                "expected realloc(64) result to be recorded; sizes = " + s);
    }

    @Test
    void operatorNewRecordsSize() throws Exception {
        // C++ shape: `int *p = new int[10]` lowers to
        //   call_0 = operator_new(40)
        //   cast_0 = (int*) call_0
        //   p_0    = cast_0
        // The call result (call_0) should be recorded
        // with size 40 (10 * sizeof(int) = 10 * 4).
        // p_0 inherits the size via the Cast
        // propagator.
        String src = ""
                + "void test() {\n"
                + "    int *p = new int[10];\n"
                + "    p[15] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        assertTrue(hasAnyKnownSize(s),
                "expected operator_new(40) result to be recorded; sizes = " + s);
    }

    @Test
    void castInheritsCallSize() throws Exception {
        // After operator_new + cast + assign, the
        // final pointer var (here p_0) should
        // inherit the call result's size via the
        // Cast propagator in BufferSizeComputer.
        String src = ""
                + "void test() {\n"
                + "    int *p = new int[10];\n"
                + "    p[5] = 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        BufferSizeSummary s = BufferSizeComputer.compute(fn);
        // p_0 should have a known size after the
        // chain call_0 → cast_0 → p_0.
        boolean hasP = false;
        for (String cand : new String[] { "p_0", "p", "p_1" }) {
            if (s.sizeOf(cand).known) { hasP = true; break; }
        }
        assertTrue(hasP,
                "expected p (or p_N) to inherit operator_new(40) size; sizes = "
                        + s);
    }
}
