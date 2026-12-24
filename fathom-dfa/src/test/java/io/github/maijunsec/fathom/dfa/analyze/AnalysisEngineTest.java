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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * Phase 1: a no-op checker lifecycle test. Verifies that the
 * engine calls every lifecycle hook in the right order with the
 * right context, and that the kind registry works.
 */
class AnalysisEngineTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    /** A trivial checker that counts how many times each lifecycle
     *  hook fires. */
    static class CountingChecker extends DfaChecker {
        final AtomicInteger initEngineCalls   = new AtomicInteger();
        final AtomicInteger initFunctionCalls = new AtomicInteger();
        final AtomicInteger checkFunctionCalls = new AtomicInteger();
        final FactKind myKind;

        CountingChecker() {
            myKind = FactKind.builder("Counting")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();
            declareKinds(myKind);
        }

        @Override public String id() { return "Counting"; }
        @Override public String description() { return "counter"; }
        @Override public Finding.Severity defaultSeverity() { return Finding.Severity.INFO; }

        @Override public void initEngine(CheckerContext ctx) {
            initEngineCalls.incrementAndGet();
            assertNotNull(ctx);
            ctx.registerKind(myKind);
        }
        @Override public void initFunction(DfaFunctionState fs) {
            initFunctionCalls.incrementAndGet();
            assertNotNull(fs);
            assertNotNull(fs.function());
        }
        @Override public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
            checkFunctionCalls.incrementAndGet();
        }
    }

    @Test
    void engineCallsLifecycleInOrder() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        CountingChecker c = new CountingChecker();
        CheckerRegistry r = CheckerRegistry.builder().addInstance(c).build();
        FindingReporter reporter = new FindingReporter();

        AnalysisEngine engine = new AnalysisEngine(store, r, reporter);
        engine.run();

        // initEngine fires exactly once
        assertEquals(1, c.initEngineCalls.get());
        // initFunction + checkFunction fire once per visited function
        // (RPO from main = [main, a] in this case; both are visited)
        assertEquals(2, c.initFunctionCalls.get());
        assertEquals(2, c.checkFunctionCalls.get());
    }

    @Test
    void emptyRegistryProducesNoFindings() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, CheckerRegistry.empty(), reporter);
        engine.run();
        assertEquals(0, reporter.size());
    }

    @Test
    void contextExposesStoreAndCallGraph() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        CountingChecker c = new CountingChecker();
        CheckerRegistry r = CheckerRegistry.builder().addInstance(c).build();
        AnalysisEngine engine = new AnalysisEngine(store, r);
        engine.run();

        CheckerContext ctx = engine.context();
        assertNotNull(ctx.store());
        assertNotNull(ctx.callGraph());
        assertEquals(2, ctx.callGraph().allFunctions().size());
    }

    @Test
    void declaredKindsAreRegisteredInContext() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        CountingChecker c = new CountingChecker();
        CheckerRegistry r = CheckerRegistry.builder().addInstance(c).build();
        AnalysisEngine engine = new AnalysisEngine(store, r);
        engine.run();

        CheckerContext ctx = engine.context();
        assertTrue(ctx.findKind("Counting").isPresent());
        assertTrue(ctx.findKind("UnknownKind").isEmpty());
    }

    @Test
    void checkerWithoutFunctionsDoesNothing() {
        // store has main only; no callers; entry point = main
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        CountingChecker c = new CountingChecker();
        CheckerRegistry r = CheckerRegistry.builder().addInstance(c).build();
        AnalysisEngine engine = new AnalysisEngine(store, r);
        engine.run();
        // initEngine still fires once
        assertEquals(1, c.initEngineCalls.get());
        // initFunction fires once for main
        assertEquals(1, c.initFunctionCalls.get());
    }

    @Test
    void registryRejectsDuplicateIds() {
        CountingChecker a = new CountingChecker();
        CountingChecker b = new CountingChecker();
        try {
            CheckerRegistry.builder().addInstance(a).addInstance(b).build();
            assertTrue(false, "expected IllegalStateException for duplicate id");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("duplicate checker id"));
        }
    }

    @Test
    void registryRejectsDuplicateKindNames() {
        // Two distinct checker classes, but they happen to register
        // a kind with the same name. The registry (or engine) must
        // catch this at construction / run time.
        class OtherChecker extends DfaChecker {
            @Override public String id() { return "Other"; }
            @Override public String description() { return "other"; }
            @Override public Finding.Severity defaultSeverity() {
                return Finding.Severity.INFO;
            }
            {
                declareKinds(FactKind.builder("Counting")  // same name as CountingChecker!
                        .with(FactKind.Trait.PROPAGATED_BY_DECL)
                        .build());
            }
        }
        CountingChecker a = new CountingChecker();
        OtherChecker b = new OtherChecker();
        CheckerRegistry r = CheckerRegistry.builder().addInstance(a).addInstance(b).build();
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        try {
            new AnalysisEngine(store, r).run();
            assertTrue(false, "expected IllegalStateException for duplicate kind");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("duplicate fact kind"),
                    "expected duplicate-kind message but got: " + e.getMessage());
        }
    }

    // ----------------------------------------------------------------
    // R159: enrichLocations post-process.
    //
    // The OSS benchmark (R158 doc) showed that TaintChecker emits
    // 1500+ findings on a single curl scan with no file path or line
    // number; the pre-R159 checkers passed a null SourceLocation to
    // the Finding ctor, so the reporters (NdjsonEmitter, SarifEmitter)
    // couldn't emit a useful filePath/range. enrichLocations
    // back-fills the SourceLocation from the at-instruction's TU
    // SourceMap.
    //
    // The tests below verify the post-process end-to-end:
    //   - finding with at-instruction + SourceMap => location filled
    //   - finding without at-instruction => location left null
    //   - finding with pre-set location => left untouched
    //   - finding whose at-instruction is not in the SourceMap => left null
    // ----------------------------------------------------------------

    /** A checker that emits a finding with only function + at-instruction
     *  (no SourceLocation) -- mirrors the pre-R159 TaintChecker pattern. */
    static class LocationlessChecker extends DfaChecker {
        @Override public String id() { return "Locationless"; }
        @Override public String description() { return "r159 test checker"; }
        @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }
        @Override public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
            // Pick the first non-Comment instruction of the first basic
            // block. R89-4 emits a "function <name> entry" Comment at
            // the top of the entry block, but the Comment is fired
            // before the AST stack has any node pushed (enterFunction
            // clears the stack), so R178's auto-record can't attach a
            // location to it. Real IR instructions (Assign, BinaryOp,
            // Return, etc.) are emitted with the enclosing
            // statement's AST on the stack and DO get a location.
            TacFunction fn = fs.function();
            if (fn == null || fn.blocks().isEmpty()) return;
            TacInstruction at = null;
            for (TacInstruction ins : fn.blocks().get(0).instructions()) {
                if (!(ins instanceof TacInstruction.Comment)) {
                    at = ins;
                    break;
                }
            }
            if (at == null) return;  // no non-Comment instruction
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    Finding.Severity.MEDIUM,
                    "r159 test finding at " + fn.name(),
                    fn, at, null, null,
                    "R159-TEST"));
        }
    }

    @Test
    void enrichLocationsBackFillsFromSourceMap() {
        // Use a multi-statement source so the SourceMap records a
        // non-zero line for the first instruction.
        String src =
                "int main() {\n"
              + "    int x = 0;\n"
              + "    int y = 1;\n"
              + "    return x + y;\n"
              + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(LocationlessChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();

        // Before R159: location would be null.
        // After R159:  the engine post-process fills in a SourceLocation
        //               from the SourceMap of the function's TU.
        int total = reporter.size();
        assertEquals(1, total, "expected exactly one finding");
        Finding f = reporter.findings().iterator().next();
        assertNotNull(f.location(),
                "R159 expected enrichLocations to fill in a SourceLocation, "
                + "but location is still null");
        // The SourceMap should give us a file path (TacDemo uses
        // "<inline>" as a sentinel for source parsed from a string)
        // and a line >= 1 (TAC instruction maps to its corresponding
        // source line).
        assertNotNull(f.location().file(),
                "expected non-null file path in SourceLocation");
        assertTrue(f.location().startLine() >= 1,
                "expected startLine >= 1, got " + f.location().startLine());
    }

    @Test
    void enrichLocationsLeavesFindingWithNoAtInstructionUntouched() {
        // Manually report a finding with at-instruction=null. The
        // post-process must not crash, must not invent a location.
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FindingReporter reporter = new FindingReporter();
        // Build a finding directly without going through the engine.
        // We need a TacFunction reference, so we use the store.
        TacFunction fn = store.allFunctionIds().stream()
                .map(id -> store.function(id).orElse(null))
                .filter(java.util.Objects::nonNull)
                .findFirst().orElseThrow();
        reporter.report(new Finding(
                Finding.Kind.SUSPICIOUS_PATH,
                Finding.Severity.MEDIUM,
                "no at-instruction",
                fn, null, null, null,
                "R159-NULL"));
        AnalysisEngine.enrichLocations(reporter, store);
        Finding f = reporter.findings().iterator().next();
        assertEquals(null, f.location(),
                "expected location to stay null when atInstruction is null");
    }

    @Test
    void enrichLocationsLeavesPresetLocationUntouched() {
        // Findings with a pre-set SourceLocation must not be overwritten
        // by the post-process -- a checker that explicitly set a
        // location knows best.
        io.github.maijunsec.fathom.tac.ir.SourceLocation preset =
                new io.github.maijunsec.fathom.tac.ir.SourceLocation("preset.c", 7, 1, 7, 2, null);
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        FindingReporter reporter = new FindingReporter();
        TacFunction fn = store.allFunctionIds().stream()
                .map(id -> store.function(id).orElse(null))
                .filter(java.util.Objects::nonNull)
                .findFirst().orElseThrow();
        TacInstruction at = fn.blocks().get(0).instructions().get(0);
        reporter.report(new Finding(
                Finding.Kind.SUSPICIOUS_PATH,
                Finding.Severity.MEDIUM,
                "preset location",
                fn, at, preset, null,
                "R159-PRESET"));
        AnalysisEngine.enrichLocations(reporter, store);
        Finding f = reporter.findings().iterator().next();
        assertEquals("preset.c", f.location().file(),
                "expected preset file path to be preserved");
        assertEquals(7, f.location().startLine(),
                "expected preset line to be preserved");
    }
}
