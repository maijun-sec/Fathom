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

import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R460-40 (2026-08-13): return-value source
 * convention.
 *
 * <p>Pre-R460-40, {@code getenv} (and similar
 * return-value sources like {@code tmpnam}) was
 * registered with {@code destArgIndex = 0} — the
 * scanner seeded the env name (a literal) as
 * TAINTED, not the env value (the actual source).
 * The Juliet CWE-78 s07 wide-char testcases use
 * exactly the {@code data = getenv("X"); ...} shape,
 * and the production R460-23 checker fired 0 in
 * s07 pre-R460-40 because the env name is a
 * literal (never tainted) so nothing reached the
 * sink.</p>
 *
 * <p>R460-40 adds a {@code returnValueSources} set
 * on the {@link TaintSourceScanner.SourceDestConvention}.
 * Sources in this set are seeded at the call's
 * target (the return value), not at an arg. The
 * caller's {@code data = getenv(...)} Assign then
 * propagates the taint from the call target to
 * {@code data}, and downstream sinks see TAINTED.</p>
 */
public class R46040ReturnValueTaintTest {

    private static TacFunction buildFunction(String source)
            throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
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

    @Test
    void getenvSeedsCallTargetNotArg() throws Exception {
        // R460-40: getenv("X") seeds the call
        // target (e.g. call_0) — the env value
        // returned by getenv — NOT arg 0 (the
        // literal "X", which is a TacConst, not
        // a TacVar at all in this shape).
        String src = ""
                + "#include <stdlib.h>\n"
                + "void bad() {\n"
                + "    char *data = getenv(\"X\");\n"
                + "    user_system(data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("getenv"));
        // The seeded var must be the call target,
        // not the env name (which is a TacConst
        // string in TAC).
        assertTrue(init.size() >= 1,
                "getenv should produce ≥ 1 seed entry; got " + init.size());
        // The seeded var should NOT be a string
        // literal; it should be a TacVar (the
        // call target).
        for (TacOperand.TacVar v : init.keySet()) {
            assertTrue(v.name() != null && !v.name().isEmpty(),
                    "seeded var name should be non-empty; got '" + v.name() + "'");
            TaintValue f = init.get(v);
            assertTrue(f.isTainted(),
                    "seeded var should be tainted; got " + f);
            // The source callee should be the
            // normalized getenv name.
            assertEquals("getenv", f.source.sourceCallee());
        }
    }

    @Test
    void returnValueSourceIsTrueForGetenv() {
        TaintSourceScanner.SourceDestConvention c =
                new TaintSourceScanner.SourceDestConvention();
        assertTrue(c.isReturnValueSource("getenv"),
                "getenv should be a return-value source");
        assertTrue(c.isReturnValueSource("getenv_2"),
                "getenv_2 should be a return-value source (Juliet alias)");
        assertTrue(c.isReturnValueSource("tmpnam"),
                "tmpnam should be a return-value source");
    }

    @Test
    void bufferSourceIsNotReturnValue() {
        // recv / fgets / fread are buffer-style
        // sources (taint the dest arg, not the
        // return value). They should NOT be in
        // the return-value set.
        TaintSourceScanner.SourceDestConvention c =
                new TaintSourceScanner.SourceDestConvention();
        assertEquals(false, c.isReturnValueSource("recv"));
        assertEquals(false, c.isReturnValueSource("fgets"));
        assertEquals(false, c.isReturnValueSource("fread"));
    }

    @Test
    void scanWithDetailsReturnsCallTargetForGetenv() throws Exception {
        // R460-40: scanWithDetails must also
        // return the call target for return-value
        // sources, not an arg.
        String src = ""
                + "void bad() {\n"
                + "    char *data = getenv(\"X\");\n"
                + "    user_system(data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        List<TaintSourceScanner.SourceHit> hits =
                TaintSourceScanner.scanWithDetails(fn, Set.of("getenv"));
        assertEquals(1, hits.size());
        TaintSourceScanner.SourceHit hit = hits.get(0);
        assertEquals("getenv", hit.calleeName);
        assertNotNull(hit.destination);
    }
}
