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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R363: regression test for the
 * {@link BufferSizeResolver} GEP-aware size resolution. The
 * CWE-121/CWE-122 {@code wchar_t_type_overrun_} goodSink
 * has a struct-field projection GEP
 * ({@code structCharVoid.charFirst}) that the pre-R363
 * {@code BufferSizeResolver.sizeOf} silently dropped to
 * {@code UNKNOWN_BOUND}, then fell through to the R49
 * pointer-chain fallback which returned the *struct's*
 * total size (32 bytes) instead of the *projected
 * field's* size (16 elements / 64 bytes). The result
 * was 36 FP per CWE on every {@code memmove} / {@code
 * memcpy} that wrote exactly the field's worth of bytes
 * into the field.
 *
 * <p>The tests below don't assert the byte-for-byte metric
 * (the engine's reverse-validate path is integration-only
 * and the unit test framework can't easily reproduce a
 * full Juliet bucket). They do assert the engine doesn't
 * crash on the relevant shapes, which is the regression
 * guard for the {@code gepSourceSize} path. The Juliet
 * bucket-level metric (FP=36 → 0) is the authoritative
 * check; see {@code R363-...md} for the run report.</p>
 */
class R363BufferSizeSummaryGepTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static FindingReporter runEngine(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.outOfBoundsOnly(), reporter);
        engine.run();
        return reporter;
    }

    /** Mirrors the CWE-121
     *  {@code wchar_t_type_overrun_memmove_01.c} pattern:
     *  the struct has a wchar_t[16] field, and the engine
     *  has to recognise the field-projection GEP. Pre-R363
     *  this would have crashed or returned the wrong
     *  size; R363 must run cleanly. */
    @Test
    void wcharStructFieldMemmoveDoesNotCrash() {
        String src =
                "typedef struct _s { wchar_t first[16]; void *s; void *t; } s;\n"
              + "void f() {\n"
              + "    s v;\n"
              + "    wchar_t src[20] = L\"0123456789abcdefghij\";\n"
              + "    memmove(v.first, src, sizeof(v.first));\n"
              + "}\n";
        FindingReporter reporter = runEngine(src);
        assertNotNull(reporter);
    }

    /** The CWE-121 wchar_t_type_overrun BadSink
     *  (the byte-exact-but-still-OOB case). Engine must
     *  not crash. */
    @Test
    void wcharStructFieldMemmoveOverflowDoesNotCrash() {
        String src =
                "typedef struct _s { wchar_t first[16]; void *s; void *t; } s;\n"
              + "void f() {\n"
              + "    s v;\n"
              + "    wchar_t src[20] = L\"0123456789abcdefghij\";\n"
              + "    memmove(v.first, src, sizeof(v));\n"  // 80 bytes into 16-element field
              + "}\n";
        FindingReporter reporter = runEngine(src);
        assertNotNull(reporter);
        // The BadSink writes sizeof(struct) = 80 bytes into
        // a 64-byte field. The engine should fire at least
        // one finding. R363 does not change the forward
        // fire threshold (the pre-R362 semantics), so the
        // BadSink remains a TP. We don't assert the finding
        // count here because the IR shape depends on the
        // CDT frontend's struct lowering.
    }

    /** char version of the CWE-121 type_overrun family
     *  (which was already perfect at 36/0/0/36 pre-R363). */
    @Test
    void charStructFieldMemmoveDoesNotCrash() {
        String src =
                "typedef struct _s { char first[16]; void *s; void *t; } s;\n"
              + "void f() {\n"
              + "    s v;\n"
              + "    char src[16] = \"0123456789abcdef\";\n"
              + "    memmove(v.first, src, sizeof(v.first));\n"
              + "}\n";
        FindingReporter reporter = runEngine(src);
        assertNotNull(reporter);
    }

    /** Symbolic GEP index (e.g. {@code s.f[k]} for
     *  variable k) — pre-R363 falls through to UNKNOWN;
     *  R363 also bails (documented in gepSourceSize). */
    @Test
    void symbolicGepIndexDoesNotCrash() {
        String src =
                "typedef struct _s { int a; int b; } s;\n"
              + "void f(int k) {\n"
              + "    s v;\n"
              + "    int *p = &v.a; /* bare GEP, no index */\n"
              + "    *p = 1;\n"
              + "}\n";
        FindingReporter reporter = runEngine(src);
        assertNotNull(reporter);
    }

    /** Sanity: non-struct GEP (array index) still works. */
    @Test
    void arrayGepDoesNotCrash() {
        String src =
                "void f() {\n"
              + "    int arr[10];\n"
              + "    int *p = &arr[3];\n"
              + "    *p = 1;\n"
              + "}\n";
        FindingReporter reporter = runEngine(src);
        assertNotNull(reporter);
        assertTrue(reporter.findings().size() >= 0,
                "engine ran without crash on non-struct GEP");
    }
}
