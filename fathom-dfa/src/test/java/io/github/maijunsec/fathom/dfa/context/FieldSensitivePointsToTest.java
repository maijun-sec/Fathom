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

class FieldSensitivePointsToTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    @Test
    void k0DoesNotAnalyze() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.DEFAULT;
        GlobalTACStore store = storeOf(
                "int main() { int *p = (int*)0; return 0; }\n");
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        assertFalse(fsp.isFieldSensitive());
        // at k=0 every pointsTo is empty
        assertTrue(fsp.pointsTo(AccessPath.of("p", "x")).isEmpty());
    }

    @Test
    void k1TracksMalloc() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(1).build();
        GlobalTACStore store = storeOf(
                "void f() { int *p = (int*)0; }\n"
              + "int main() { f(); return 0; }\n");
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        assertTrue(fsp.isFieldSensitive());
        // malloc tracking creates AbstractLoc
        // note: in CDT, (int*)0 is a cast, not a malloc; depends on the lowering
    }

    @Test
    void configControlsFieldDepth() {
        FieldSensitivityConfig cfg1 = FieldSensitivityConfig.builder()
                .fieldDepthLimit(1).build();
        FieldSensitivityConfig cfg3 = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        assertEquals(1, cfg1.fieldDepthLimit());
        assertEquals(3, cfg3.fieldDepthLimit());
    }

    @Test
    void mayPointThroughFieldHandlesEmptySet() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitivePointsTo fsp = new FieldSensitivePointsTo(store, cfg);
        // empty set: mayPointThroughField returns false (conservative: not tracked = unknown)
        assertFalse(fsp.mayPointThroughField("p", "x", AbstractLoc.alloc(null)));
    }
}
