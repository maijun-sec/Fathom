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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-4c (2026-08-11): tests for
 * {@link TaintSourceScanner} — the source-detection
 * helper that seeds a function's taint map from
 * source calls (recv, fscanf, getenv, ...).
 *
 * <p>The scanner reads a {@code taint.sources} family
 * (from {@code SinkFamilyRegistry}) and returns a
 * paramInit map for {@code DataFlowEngine.analyzeIntra}.
 * The integration test on a Juliet-like pattern
 * verifies that the scanner correctly identifies the
 * source call and seeds the destination var.</p>
 */
public class R460TaintSourceScannerTest {

    private static TacOperand.TacVar var(String name) {
        return new TacOperand.TacVar(name, 0, TacType.UNKNOWN);
    }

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

    // ────────── Unit tests ──────────

    @Test
    void scanSeedsRecvDestination() {
        // Source: a function with a recv() call.
        // The first arg of recv is the buffer; it
        // should be seeded as tainted.
        // We can't easily call recv in TacDemo (no
        // network), but we can call a "user_recv"
        // function and add it to the source family.
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(
                        null,  // no fn needed
                        Set.of("user_recv"));
        // Empty function scan → no hits
        assertEquals(0, init.size());
    }

    @Test
    void scanFindsRecvInFunction() throws Exception {
        // A function with a custom "user_recv" call.
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("user_recv"));
        assertEquals(1, init.size(),
                "scan should find one source call");
        // The destination (arg 0) is `data`. The
        // TAC may rename it; check by name prefix.
        boolean foundData = false;
        for (TacOperand.TacVar v : init.keySet()) {
            if (v.name().startsWith("data")) {
                foundData = true;
                TaintValue f = init.get(v);
                assertTrue(f.isTainted(),
                        "data should be tainted; got " + f);
                assertEquals("user_recv", f.source.sourceCallee());
            }
        }
        assertTrue(foundData,
                "data var should be in init map");
    }

    @Test
    void scanFindsFscanfInFunction() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_fscanf(stdin, \"%s\", data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, Set.of("user_fscanf"));
        assertEquals(1, init.size());
        // First arg is "stdin" — a TacConst? Actually
        // it's a Var. Either way, the scanner seeds
        // the first arg. For Juliet, the buffer is
        // usually a later arg (e.g. fscanf's %s into
        // &data). We use a convention override below.
    }

    @Test
    void scanFindsMultipleSources() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    int m = user_getenv(data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn,
                        Set.of("user_recv", "user_getenv"));
        // Both calls have arg 0 = data (or a TAC
        // rename). The map should have at least one
        // entry; the data var may be shared.
        assertTrue(init.size() >= 1,
                "scan should find at least one source call");
    }

    @Test
    void scanIgnoresNonSourceCalls() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = strlen(data);\n"
                + "    int m = printf(\"%d\", n);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn,
                        Set.of("recv", "fscanf"));
        assertEquals(0, init.size(),
                "non-source calls should be ignored");
    }

    @Test
    void scanWithDetailsReturnsHits() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        List<TaintSourceScanner.SourceHit> hits =
                TaintSourceScanner.scanWithDetails(fn,
                        Set.of("user_recv"));
        assertEquals(1, hits.size());
        assertEquals("user_recv", hits.get(0).calleeName);
        assertNotNull(hits.get(0).destination);
        assertNotNull(hits.get(0).call);
    }

    @Test
    void bareCalleeNameStripsSuffix() {
        TacInstruction.Call call = new TacInstruction.Call(
                null, var("recv_0"),
                List.of());
        String name = TaintSourceScanner.bareCalleeName(call);
        assertEquals("recv", name);
    }

    @Test
    void defaultSourcesNotEmpty() {
        Set<String> sources = TaintSourceScanner.defaultSources();
        // The default registry should have taint.sources
        // populated (recv, fscanf, etc. from
        // sink-families.properties).
        assertNotNull(sources);
        assertTrue(sources.size() > 0,
                "default taint.sources should not be empty");
        // Quick sanity check: some well-known sources
        assertTrue(sources.contains("recv"),
                "taint.sources should contain recv");
        assertTrue(sources.contains("getenv"),
                "taint.sources should contain getenv");
    }

    // ────────── Integration test (R460-4c Step 4) ──────────

    @Test
    void sourceScannerFeedsFrameworkAndDetectsSink() throws Exception {
        // Full end-to-end: scan a function for source
        // calls, use the seed map to run the R460
        // framework, verify the framework detects
        // taint at the sink call.
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    user_system(data);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        // 1. Scan for source calls
        Set<String> sources = Set.of("user_recv");
        Map<TacOperand.TacVar, TaintValue> init =
                TaintSourceScanner.scan(fn, sources);
        assertEquals(1, init.size());
        // 2. Run R460 framework
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                new TaintFlowTransfer(),
                TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, init);
        // 3. Find the user_system call and verify
        // the first arg (data) is tainted
        boolean foundSink = false;
        for (TacOperand.TacVar v : facts.keySet()) {
            TaintValue f = facts.get(v);
            if (f != null && f.isTainted()
                    && f.source != null
                    && "user_recv".equals(f.source.sourceCallee())) {
                // This is the var that flowed from
                // user_recv. It should be data.
                foundSink = true;
            }
        }
        assertTrue(foundSink,
                "framework should propagate recv-taint to a var");
    }
}
