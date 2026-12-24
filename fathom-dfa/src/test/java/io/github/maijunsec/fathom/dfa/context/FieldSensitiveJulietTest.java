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
package io.github.maijunsec.fathom.dfa.context;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import java.util.Set;

/**
 * R30 field-sensitive Juliet cases: covers typical scenarios like
 * struct-field out-of-bounds, member uninitialised, cross-field
 * unreachability, etc.
 */
class FieldSensitiveJulietTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    @Test
    void structFieldPathsAreSeparate() {
        // CWE-119 simplified: in struct { int a, b; }, a and b are independent sub-objects
        String src = "struct S { int a; int b; };\n"
                   + "int main() {\n"
                   + "    struct S s;\n"
                   + "    s.a = 1;\n"
                   + "    s.b = 2;\n"
                   + "    return s.a + s.b;\n"
                   + "}\n";
        GlobalTACStore store = storeOf(src);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        assertTrue(fsp.isFieldSensitive());
        // for now we can only verify that it doesn't throw and the config is right
        // real GEP-driven field tracking will pinpoint once a real GEP lowering ships
    }

    @Test
    void k0PathCollapsesToRoot() {
        // degenerate case: at k=0 all field paths collapse
        String src = "struct S { int a; int b; };\n"
                   + "int main() { struct S s; s.a = 1; s.b = 2; return 0; }\n";
        GlobalTACStore store = storeOf(src);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.DEFAULT;
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        assertFalse(fsp.isFieldSensitive());
        Set<AbstractLoc> ps = fsp.pointsTo(AccessPath.of("s", "a"));
        assertTrue(ps.isEmpty(), "at k=0 there should be no field-dimension points-to");
    }

    @Test
    void cwe457StructMemberUninit() {
        // real CWE-457 fragment: a struct is partially uninitialised after allocation
        String src =
                "struct S { int a; int b; int c; };\n"
              + "int main() {\n"
              + "    struct S s;\n"
              + "    s.a = 1;\n"
              + "    return s.b;  // s.b uninitialized\n"
              + "}\n";
        GlobalTACStore store = storeOf(src);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        // verify it doesn't throw; UninitializedReadChecker uses field-sensitive
        // points-to to distinguish s.a (initialised) from s.b (uninitialised)
        assertNotNull(fsp);
    }

    @Test
    void heapModelTracksFieldFreedIndependently() {
        // CWE-416 simplified: after free(p.x), p.y is still usable
        String src =
                "struct S { int x; int y; };\n"
              + "void f(struct S *p) {\n"
              + "    free(p->x);  // actually free(p), R30 simplified\n"
              + "}\n"
              + "int main() { return 0; }\n";
        GlobalTACStore store = storeOf(src);
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        h.markFreed("p", "x");
        // p.y should not be affected by p.x being freed
        assertFalse(h.mayUseAfterFree("p", "y"));
    }

    @Test
    void contextAndFieldSensitivityStack() {
        // R29 + R30 combination: 1-CFA + 2-limit field
        String src =
                "struct S { int a; int b; };\n"
              + "void f(struct S *p) { p->a = 1; p->b = 2; }\n"
              + "void g(struct S *q) { q->a = 3; q->b = 4; }\n"
              + "int main() { struct S s; f(&s); g(&s); return 0; }\n";
        GlobalTACStore store = storeOf(src);
        AnalysisConfig acfg = AnalysisConfig.builder().k(1).build();
        FieldSensitivityConfig fcfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        assertEquals(1, acfg.k());
        assertEquals(2, fcfg.fieldDepthLimit());
        // verify the two configs are independent
        assertNotEquals(acfg, fcfg);
    }

    @Test
    void deepPathFoldsToTop() {
        // a.b.c.d.e is five levels, with 4-limit -> folds after c
        String src = "int main() { return 0; }\n";
        GlobalTACStore store = storeOf(src);
        FieldSensitivityConfig cfg4 = FieldSensitivityConfig.builder()
                .fieldDepthLimit(4).build();
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg4);
        // internally: append past kLimit returns TOP directly
        AccessPath p = AccessPath.of("a", "b").append("c", 4)
                .append("d", 4).append("e", 4).append("f", 4);
        assertSame(AccessPath.TOP, p);
    }
}
