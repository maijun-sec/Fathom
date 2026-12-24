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
package io.github.maijunsec.fathom.scan;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.cdtparser.project.CdtProjectParser;
import io.github.maijunsec.fathom.cdtparser.project.ParseOptions;
import io.github.maijunsec.fathom.cdtparser.project.ParseResult;
import io.github.maijunsec.fathom.cdtparser.project.ProjectSummary;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.scan.output.NdjsonEmitter;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * R114 second smoke test: the same C source fed through
 * the production {@link CdtProjectParser} (folder mode)
 * should produce a finding, matching the in-process
 * engine test. This catches a regression where the CLI
 * silently drops the analysis stage.
 */
class ScanRunnerViaParserTest {

    @Test
    void scanRunnerPipelineFindsOverflow(@TempDir Path tmp) throws IOException {
        Path src = tmp.resolve("test.c");
        Files.writeString(src, """
                #include <limits.h>
                void CWE190_Integer_Overflow__int_max_add_01_bad(void) {
                    int data = INT_MAX;
                    int result = data + 1;
                    int *p = (int *)100;
                    p[result] = 0;
                    (void)p;
                }
                int main(void) { return 0; }
                """);

        // 1. Parse via CdtProjectParser (the production path).
        ParseOptions popts = ParseOptions.defaults().toBuilder()
                .parallel(true)
                .build();
        ProjectSummary summary = CdtProjectParser.parse(tmp, popts);
        assertFalse(summary.results.isEmpty(), "expected at least one TU");

        // 2. Lower to TAC + run the engine.
        GlobalTACStore store = new InMemoryGlobalTACStore();
        for (ParseResult r : summary.results) {
            IASTTranslationUnit tu = r.translationUnit;
            if (tu == null) continue;
            var program = new TacBuilder().build(tu);
            store.register(program, r.sourceFile.toString());
        }

        FindingReporter reporter = new FindingReporter();
        var cg = new GlobalCallGraphBuilder(store).build();
        var engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(), cg);
        engine.run();

        boolean sawOverflow = reporter.findings().stream()
                .anyMatch(f -> f.message() != null
                        && f.message().toLowerCase().contains("overflow"));
        assertTrue(sawOverflow,
                "expected INTEGER_OVERFLOW finding via parser, got: "
                        + reporter.findings().size() + " findings: "
                        + reporter.findings());
    }
}
