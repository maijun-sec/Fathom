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
/*
 * R388 (2026-08-08): verify whether the CWE-78
 * TaintChecker fires on the Win32 `_spawnl` /
 * `_spawnlp` / `_spawnv` / `_spawnvp` sinks. The
 * per-bucket FN on the w32_* families (124-166)
 * suggests some of these aren't being detected.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class R388Cwe78W32SpawnTest {

    /**
     * R388: minimal synthetic — `data` is tainted (recv),
     * then passed to `_spawnl`. Should fire.
     */
    @Test
    void cwe78W32SpawnlFires() {
        String src =
                "#include <process.h>\n"
                + "void bad() {\n"
                + "    char data[100];\n"
                + "    data[0] = 0;\n"
                + "    recv(0, data, 100, 0);\n"
                + "    _spawnl(0, \"/bin/sh\", \"/bin/sh\", \"-c\", data, 0);\n"
                + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "R388: _spawnl sink must fire >=1, got " + n);
    }

    /**
     * R388: minimal synthetic — same as above but with
     * `_spawnlp`. Should fire.
     */
    @Test
    void cwe78W32SpawnlpFires() {
        String src =
                "#include <process.h>\n"
                + "void bad() {\n"
                + "    char data[100];\n"
                + "    data[0] = 0;\n"
                + "    recv(0, data, 100, 0);\n"
                + "    _spawnlp(0, \"sh\", \"-c\", data, 0);\n"
                + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "R388: _spawnlp sink must fire >=1, got " + n);
    }

    private static int runAndCount(String src) {
        // Use the same parse path as the Juliet runner.
        String srcForParse = JulietSupport.withHeader(src, "test.c");
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacBuilder.setPreserveMemberCallNameForTU(null);
        s.register(new TacBuilder().build(TacDemo.parse(srcForParse)),
                "test.c");
        GlobalTACStore store = s;
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (var f : reporter.findings()) {
            n++;
        }
        return n;
    }
}
