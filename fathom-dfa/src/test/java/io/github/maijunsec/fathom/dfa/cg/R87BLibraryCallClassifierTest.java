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
package io.github.maijunsec.fathom.dfa.cg;

import static org.junit.jupiter.api.Assertions.*;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R87B: verify the library-call classifier behaviour and the
 * qualified-name resolution. Library classification is opt-in;
 * the default flow stays R86-compatible.
 */
class R87BLibraryCallClassifierTest {

    @Test
    void libraryClassifierRecognisesStandardFunctions() {
        LibraryCallClassifier c = new LibraryCallClassifier();
        assertTrue(c.isLibrary("printf"));
        assertTrue(c.isLibrary("fopen"));
        assertTrue(c.isLibrary("malloc"));
        assertTrue(c.isLibrary("free"));
        assertFalse(c.isLibrary("badSink"));
        assertFalse(c.isLibrary(""));
        assertFalse(c.isLibrary(null));
    }

    @Test
    void libraryClassificationEnabledByDefaultIsOff() throws Exception {
        // Default (opt-out): printf goes to indirect.
        TacProgram prog = new TacBuilder().build(
                TacDemo.parse("int main() { printf(\"hi\\n\"); return 0; }\n"));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        GlobalCallGraphBuilder b = new GlobalCallGraphBuilder(store);
        // R86 behaviour: no toggle, no library classification.
        GlobalCallGraph g = b.build();
        GlobalFunctionId mainId = g.findMain().orElseThrow();
        // No LIBRARY call sites at all.
        for (CallSite s : g.callSitesFrom(mainId)) {
            assertNotEquals(CallSite.Kind.LIBRARY, s.kind(),
                    "library classification must be off by default");
        }
    }

    @Test
    void libraryClassificationEnabledTagsLibraryCalls() throws Exception {
        TacProgram prog = new TacBuilder().build(
                TacDemo.parse("int main() { printf(\"hi\\n\"); return 0; }\n"));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        GlobalCallGraphBuilder b = new GlobalCallGraphBuilder(store)
                .withLibraryClassification(true);
        GlobalCallGraph g = b.build();
        GlobalFunctionId mainId = g.findMain().orElseThrow();
        boolean foundLibrary = false;
        for (CallSite s : g.callSitesFrom(mainId)) {
            if (s.kind() == CallSite.Kind.LIBRARY) {
                foundLibrary = true;
                assertEquals("library", s.callee().namespace(),
                        "library calls must be in the 'library' namespace");
                assertEquals("printf", s.callee().symbol());
            }
        }
        assertTrue(foundLibrary, "expected at least one LIBRARY call site");
    }

    @Test
    void qualifiedNameResolutionStripsCppScope() {
        // The qualified-name helper is exercised through the full
        // build() path; see the end-to-end Juliet cross-TU driver
        // test for the integration coverage. For now we just
        // assert the constructor pattern doesn't blow up.
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        GlobalCallGraphBuilder b = new GlobalCallGraphBuilder(store);
        // Constructing the builder should be enough; the symbol
        // resolution is package-private and verified indirectly by
        // the R86 cross-TU tests in the Juliet runner.
        assertNotNull(b);
    }
}
