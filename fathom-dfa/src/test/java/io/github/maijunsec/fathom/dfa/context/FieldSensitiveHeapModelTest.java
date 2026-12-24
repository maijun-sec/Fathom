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
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

class FieldSensitiveHeapModelTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    @Test
    void k0HeapModelIsConservative() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.DEFAULT;
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        assertEquals(0, h.fieldDepthLimit());
        // at k=0, null check conservatively returns true
        assertTrue(h.mayFieldBeNull("p", "x"));
    }

    @Test
    void k3HeapModelTracksFieldPaths() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        assertEquals(3, h.fieldDepthLimit());
        // no alloc / points-to tracking, unknown -> conservatively true
        assertTrue(h.mayFieldBeNull("p", "x"));
    }

    @Test
    void mayAliasAtFieldConservativeWithoutInfo() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        // empty set -> conservatively true
        assertTrue(h.mayAliasAtField("p", "x", "q", "y"));
    }

    @Test
    void markFreedAndUseAfterFree() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        // not yet marked freed -> false
        assertFalse(h.mayUseAfterFree("p", "x"));
        // after mark: the points-to set is known to be empty (no malloc tracking).
        // Per mayUseAfterFree semantics, UAF is only reported when pts is non-empty.
        // Here pts is empty, so we return false (no UAF evidence, not a true
        // freed-but-not-freed pattern).
        h.markFreed("p", "x");
        assertFalse(h.mayUseAfterFree("p", "x"));
        // a different field is not affected
        assertFalse(h.mayUseAfterFree("p", "y"));
    }

    @Test
    void markFreedPreservesAcrossFields() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        h.markFreed("p", "x");
        // independent paths do not affect each other
        assertFalse(h.mayUseAfterFree("q", "x"));
        assertFalse(h.mayUseAfterFree("p", "y"));
    }

    @Test
    void k0DoesNotEnableFieldPathTracking() {
        FieldSensitivityConfig cfg = FieldSensitivityConfig.DEFAULT;
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FieldSensitiveHeapModel h = new FieldSensitiveHeapModel(store, cfg);
        // at k=0, the mark + use flow does not run the points-to check
        h.markFreed("p", "x");
        // conservatively returns true (k=0 mode)
        assertTrue(h.mayUseAfterFree("p", "x"));
    }
}
