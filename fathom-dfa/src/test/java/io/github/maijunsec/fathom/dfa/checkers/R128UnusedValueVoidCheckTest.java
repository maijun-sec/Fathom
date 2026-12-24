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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

import org.junit.jupiter.api.Test;

/**
 * R128: verifies that {@link UnusedValueChecker} suppresses
 * discarded call results for any user-defined {@code void}
 * function via the function's declared return type, not via a
 * hard-coded name whitelist. Pre-R128, the JULIET_VOID_HELPERS
 * set was required because the TAC builder did not populate
 * {@code TacFunction.returnType}; R128 wires the type
 * through.
 */
class R128UnusedValueVoidCheckTest {

    private static List<Finding> run(String src, String filename) {
        String wrapped = JulietSupport.withHeader(src, filename);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(wrapped));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, filename);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.codeQualityOnly(), reporter);
        engine.run();
        return reporter.findings();
    }

    private static long countUnusedValue(List<Finding> findings) {
        return findings.stream()
                .filter(f -> f.kind() == Finding.Kind.UNUSED_VALUE)
                .count();
    }

    @Test
    void userDefinedVoidFunctionIsNotReportedAsUnused() {
        // Pre-R128: this would have fired as a false positive
        // because neither `printLine` nor `good1` nor any
        // other name matches `do_nothing`, so the discarded
        // call would have been reported.
        // R128: the user-defined `void do_nothing()` has
        // TacType.Void returnType (now populated), so the
        // discarded call is correctly suppressed.
        String src = ""
                + "void do_nothing(void) { }\n"
                + "void test(void) { do_nothing(); }\n";
        List<Finding> findings = run(src, "r128_user_void.c");
        assertEquals(0L, countUnusedValue(findings),
                "R128: user-defined void function should be suppressed, got "
                        + findings);
    }

    @Test
    void intReturnFunctionIsStillReported() {
        // The conservative-fall-back: if the function returns
        // a non-void type (int, pointer, etc.) and the user
        // discards the value, that IS a real UNUSED_VALUE
        // bug and must continue to fire.
        String src = ""
                + "int compute(void) { return 42; }\n"
                + "void test(void) { compute(); }\n";
        List<Finding> findings = run(src, "r128_int_unused.c");
        assertTrue(countUnusedValue(findings) >= 1,
                "R128: int-returning function called without using "
                        + "return should still fire UNUSED_VALUE, got " + findings);
    }

    @Test
    void voidPointerFunctionIsReportedAsUnused() {
        // R129: `void *foo()` is *not* the same as `void foo()`
        // for the purposes of UNUSED_VALUE — the caller has a
        // real return value (a pointer) which they are
        // discarding, and that's a real UNUSED_VALUE bug. The
        // pre-R129 build materialised the return type as
        // `TacType.Void()` (because the declaration specifier
        // is `void` and the declarator's `*` was not being
        // wrapped), which made `isVoidCallee` incorrectly
        // suppress the call. R129 wraps the declarator's
        // pointer operator via `DeclaratorTranslator.wrapType`,
        // so the return type is now `TacType.Pointer(Void)`
        // and the call site's discarded return is correctly
        // reported.
        String src = ""
                + "void *alloc_buffer(void) { return 0; }\n"
                + "void test(void) { alloc_buffer(); }\n";
        List<Finding> findings = run(src, "r129_voidptr_unused.c");
        assertTrue(countUnusedValue(findings) >= 1,
                "R129: void* function call should fire UNUSED_VALUE "
                        + "(discarded pointer return), got " + findings);
    }
}
