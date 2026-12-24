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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R174 (2026-08-01): UninitChecker FP reduction — verify
 * the {@code isParameter} + {@code isGepOnInit} helpers cut
 * the dominant zlib false-positive patterns
 * (struct-pointer params being read/field-accessed,
 * pointer params being passed to library calls) without
 * losing the canonical CWE-457 bad pattern (Load/Call of a
 * *local* that is never initialised).
 *
 * <p>The helpers are {@code private static} in
 * {@link UninitializedReadChecker}; this test exercises
 * them through the public checker API (end-to-end via
 * {@link AnalysisEngine}).</p>
 *
 * <p>Test strategy:
 * <ol>
 *   <li><b>TP preserved</b> — Call with a *local* never
 *       initialised still fires (the canonical CWE-457
 *       char_pointer bad pattern from Juliet).</li>
 *   <li><b>FP cut — param field access</b> — Field read
 *       on a struct-pointer param does NOT fire (zlib
 *       {@code strm->state} pattern).</li>
 *   <li><b>FP cut — param to library call</b> — Call
 *       with a struct-pointer param as first arg does
 *       NOT fire (zlib {@code fprintf(file, ...)},
 *       {@code free(p)} pattern).</li>
 *   <li><b>FP cut — GEP-on-param read</b> — Load of
 *       {@code arr[i]} where {@code arr} is a param does
 *       NOT fire (zlib's parameter-indexed struct read
 *       pattern).</li>
 *   <li><b>Sanity</b> — GEP on a *local* never
 *       initialised still fires (the GEP-on-init
 *       relaxation is conservative).</li>
 * </ol>
 */
class R174UninitParamSkipTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static TacFunction firstFunction(String src) {
        IASTTranslationUnit tu = TacDemo.parse(src);
        TacProgram prog = new TacBuilder().build(tu);
        assertEquals(1, prog.functions().size(),
                "expected exactly one function");
        return prog.functions().get(0);
    }

    private static int runAndCountUninit(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uninitReadOnly(), reporter);
        engine.run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            // R174 note: the UninitChecker emits
            // Finding.Kind.UNINITIALISED_READ; the engine's
            // post-processor converts that to ruleId
            // "fathom:CWE-457". We match on the kind to
            // stay robust to ruleId prefixing changes.
            if (f.kind() == Finding.Kind.UNINITIALISED_READ) n++;
        }
        return n;
    }

    // ──────────────── TP cases (must still fire) ────────────────

    /**
     * CWE-457 canonical bad pattern (Juliet
     * char_pointer_01 / s01): a local pointer is
     * declared and immediately used without init. Must
     * still fire after R174.
     */
    @Test
    void localUninitPointerCallStillFires() {
        // `data` is a local (NOT a param), never written
        // before being passed to printLine. Mirrors the
        // Juliet CWE457_..._char_pointer_01 bad body,
        // which the existing Cwe457Debug harness shows
        // fires as UNINIT.
        String src = "extern void printLine(const char *);\n" +
                "void CWE457_char_pointer_bad() {\n" +
                "    char * data;\n" +
                "    printLine(data);\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertTrue(n >= 1,
                "local uninit call should still fire; got " + n);
    }

    // ──────────────── FP-cut cases (param must NOT fire) ────────────────

    /**
     * zlib pattern: a function takes a struct pointer and
     * reads a field. Pre-R174 the field access fired as
     * "field access on uninitialized local" because the
     * struct pointer is "no Alloca, no Store" from the
     * callee's view. R174 isParameter skip cuts this.
     */
    @Test
    void structPointerParamFieldAccessNoFire() {
        // Simulate zlib's `int inflateReset(z_streamp strm)`
        // reading `strm->state`.
        String src = "typedef struct { int state; int total; } z_state;\n" +
                "int inflateReset(z_state *strm) {\n" +
                "    return strm->state;\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertEquals(0, n,
                "struct-pointer param field access is C-ABI init; got " + n);
    }

    /**
     * zlib pattern: a function takes a file pointer and
     * passes it to fprintf. Pre-R174 this fired as
     * "call passes uninitialized local to fprintf".
     */
    @Test
    void fileParamPassToFprintfNoFire() {
        String src = "typedef struct _IO_FILE FILE;\n" +
                "extern int fprintf(FILE *, const char *, ...);\n" +
                "void log_msg(FILE *file, const char *msg) {\n" +
                "    fprintf(file, \"%s\\n\", msg);\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertEquals(0, n,
                "file param passed to fprintf is C-ABI init; got " + n);
    }

    /**
     * zlib pattern: free() of a heap-allocated pointer
     * param. Pre-R174 this fired as "call passes
     * uninitialized local to free" because the heap
     * pointer has no Alloca/Store/Call(malloc) in the
     * callee.
     */
    @Test
    void heapPointerParamFreeNoFire() {
        String src = "extern void free(void *);\n" +
                "void release(void *p) {\n" +
                "    free(p);\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertEquals(0, n,
                "heap pointer param to free is C-ABI init; got " + n);
    }

    /**
     * zlib pattern: a function copies a string with
     * strcpy using two pointer params. Pre-R174 this
     * fired as "call passes uninitialized local to
     * strcpy" etc.
     */
    @Test
    void twoPointerParamsStrcpyNoFire() {
        String src = "extern char *strcpy(char *, const char *);\n" +
                "void copy_string(char *dst, const char *src) {\n" +
                "    strcpy(dst, src);\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertEquals(0, n,
                "two pointer params to strcpy are C-ABI init; got " + n);
    }

    /**
     * zlib pattern: a function reads {@code arr[i]} where
     * {@code arr} is a function param. Pre-R174 this
     * fired as "load from uninitialized local: gep_0"
     * because {@code gep_0 = gep arr, i} lowered to a
     * Load whose address is a GEP result, and the
     * GEP-result's "init status" was tracked as
     * independent from {@code arr}'s. R174 isGepOnInit
     * walks the GEP chain back to the base param and
     * defers to {@code hasNoPriorInit(base)} — for a
     * param, this returns false (init), so the GEP
     * result is init, so the Load is skipped.
     */
    @Test
    void gepOnParamArrayReadNoFire() {
        // arr is a function param; arr[i] reads a
        // primitive field via GEP. Pre-R174 this fired;
        // R174 cuts it.
        String src = "int get_first(int *arr, int i) {\n" +
                "    return arr[i];\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertEquals(0, n,
                "GEP-on-param read is C-ABI init; got " + n);
    }

    /**
     * Sanity: the {@code isGepOnInit} relaxation does NOT
     * over-skip when the GEP base is a *local* that is
     * never initialised. The canonical CWE-457
     * struct_array_uninit bad pattern lowers to
     * `Load(gep(data_uninit, i))` and must still fire.
     */
    @Test
    void gepOnUninitLocalStillFires() {
        // data is a LOCAL (not a param), never written.
        // Reading data[0] must still fire.
        String src = "extern void printIntLine(int);\n" +
                "void CWE457_int_array_bad() {\n" +
                "    int *data;\n" +
                "    printIntLine(data[0]);\n" +
                "}\n";
        int n = runAndCountUninit(src);
        assertTrue(n >= 1,
                "GEP on uninit LOCAL must still fire; got " + n);
    }

    // ──────────────── IR-contract test (TacFunction.parameters) ────────────────

    /**
     * Sanity: the IR contract for {@code isParameter} is
     * that {@code TacFunction.parameters()} returns the
     * formal parameter list with their SSA versions
     * (e.g. {@code arr_0}). The R174 fix matches by name
     * (TacVar's {@code toString} = {@code name_version}),
     * so a local re-declared with the same name as a
     * param but a different version is NOT a param. This
     * test pins the IR-side contract so the R174 helper
     * semantics are stable.
     */
    @Test
    void parameterListContainsSsaVersionedNames() {
        TacFunction fn = firstFunction(
                "int f(int *p, char *q) { return 0; }\n");
        var params = fn.parameters();
        assertNotNull(params, "parameters() must not be null");
        assertEquals(2, params.size(), "expected 2 parameters");
        for (var p : params) {
            assertTrue(p.name() != null && !p.name().isEmpty(),
                    "param name should be non-empty");
            assertTrue(p.version() >= 0,
                    "param SSA version should be non-negative; got "
                            + p.version());
        }
        // First param is `int *p`, second is `char *q`.
        // The TacVar toString format is `name_version`.
        assertTrue(params.get(0).toString().startsWith("p_"),
                "first param should be p_<ver>, got " + params.get(0));
        assertTrue(params.get(1).toString().startsWith("q_"),
                "second param should be q_<ver>, got " + params.get(1));
    }
}
