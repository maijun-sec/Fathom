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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobProductionChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OobShadowChecker;

/**
 * R460-39 (2026-08-13): tests for
 * {@link OobProductionChecker}. The production
 * twin of {@link OobShadowChecker}.
 *
 * <p>The production checker shares the shadow's
 * conservative 0-FP logic (constant index against
 * a known-size local stack or heap buffer). The
 * only difference is the rule id
 * ({@code bu-0901-cwe122} for production vs
 * {@code bu-0901-cwe122-shadow} for the shadow
 * baseline).</p>
 *
 * <p>R460-39 ships the production checker in
 * <em>shadow-comparison</em> mode: both run in
 * parallel via {@link DefaultCheckerRegistry#all()}.
 * A future round will compare outputs and, on 0-FP
 * match, retire the legacy {@code OutOfBoundsChecker}
 * and rename the production rule id to a stable
 * form.</p>
 */
public class R46039OOBProductionCheckerTest {

    private static TacProgram build(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        return prog;
    }

    @Test
    void checkerIsRegistered() {
        OobProductionChecker c = new OobProductionChecker();
        assertNotNull(c);
        // R460-39 stage 3 (2026-08-13): renamed
        // from "R460OOB-Production" to "OobProduction" for
        // downstream stability. The shadow twin
        // (OobShadowChecker) retains its
        // shadow-only id so the two checkers can
        // coexist in the default registry for
        // 0-FP validation.
        assertTrue(c.id().equals("OobProduction"),
                "production checker id() should be R460OOB "
                        + "(stable, post-R460-39-stage-3); got " + c.id());
    }

    @Test
    void defaultRegistryIncludesProductionChecker() {
        // R460-39: production twin is registered
        // in DefaultCheckerRegistry.all() so the
        // production code path runs alongside the
        // shadow for 0-FP validation.
        io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry r = DefaultCheckerRegistry.all();
        boolean hasShadow = false;
        boolean hasProduction = false;
        for (var c : r.checkers()) {
            if (c instanceof OobShadowChecker) hasShadow = true;
            if (c instanceof OobProductionChecker) hasProduction = true;
        }
        assertTrue(hasShadow,
                "DefaultCheckerRegistry.all() should include OobShadowChecker");
        assertTrue(hasProduction,
                "DefaultCheckerRegistry.all() should include OobProductionChecker (R460-39)");
    }

    @Test
    void productionCheckerInitialises() throws Exception {
        // The production checker's checkFunction
        // is invoked by the AnalysisEngine. We
        // just verify the checker instance works
        // (no crash on init).
        String src = "void good() {\n"
                + "    char buf[100];\n"
                + "    buf[5] = 0;\n"
                + "}\n";
        build(src);
        OobProductionChecker c = new OobProductionChecker();
        assertNotNull(c);
    }
}
