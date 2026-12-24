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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * R606-0 diagnostic: which ruleId is producing the 700 TP / 700 FP
 * on CWE-606? Run the engine on a small sample of CWE-606 files
 * (BAD only) and group findings by ruleId + kind + message, then
 * print the top contributors.
 */
public class R606Cwe606RuleIdDiagTest {

    @Test
    public void diagCwe606() throws Exception {
        Path root = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master", "C", "testcases",
                "CWE606_Unchecked_Loop_Condition");
        if (!java.nio.file.Files.isDirectory(root)) {
            assumeTrue(false, "Juliet CWE-606 dir not present");
            return;
        }
        Map<String, Integer> byRule = new LinkedHashMap<>();
        Map<String, Integer> byKind = new LinkedHashMap<>();
        Map<String, Integer> byMsg = new LinkedHashMap<>();
        int total = 0;
        int filesTested = 0;
        // Sample 8 bad files (one per category)
        String[] cats = new String[] {
                "char_connect_socket_01", "char_console_01",
                "char_file_01", "char_listen_socket_01",
                "char_environment_01", "wchar_t_connect_socket_01",
                "wchar_t_console_01", "wchar_t_listen_socket_01" };
        CheckerRegistry reg = DefaultCheckerRegistry.all();
        for (String cat : cats) {
            String fname = "CWE606_Unchecked_Loop_Condition__" + cat + ".c";
            Path file = root.resolve(fname);
            if (!java.nio.file.Files.isRegularFile(file)) continue;
            String src = Files.readString(file);
            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            store.register(new TacBuilder().build(TacDemo.parse(src)), fname);
            FindingReporter rep = new FindingReporter();
            new AnalysisEngine(store, reg, rep).run();
            filesTested++;
            for (Finding f : rep.findings()) {
                String fName = f.function() == null ? "<null>" : f.function().name();
                if (!fName.contains("_bad")) continue;
                total++;
                String rule = f.ruleId() == null ? "<null>" : f.ruleId();
                String kind = f.kind().name();
                String msg = f.message();
                byRule.merge(rule, 1, Integer::sum);
                byKind.merge(kind, 1, Integer::sum);
                byMsg.merge(msg, 1, Integer::sum);
            }
            TacBuilder.setPreserveMemberCallNameForTU(null);
        }
        System.out.println("===== R606-0 diag: CWE-606 BAD findings (sample) =====");
        System.out.println("Files tested: " + filesTested);
        System.out.println("Total findings: " + total);
        System.out.println("By ruleId:");
        byRule.entrySet().stream()
                .sorted((a, b) -> b.getValue() - a.getValue())
                .forEach(e -> System.out.println("  " + e.getValue() + "  " + e.getKey()));
        System.out.println("By kind:");
        byKind.entrySet().stream()
                .sorted((a, b) -> b.getValue() - a.getValue())
                .forEach(e -> System.out.println("  " + e.getValue() + "  " + e.getKey()));
        System.out.println("By message:");
        byMsg.entrySet().stream()
                .sorted((a, b) -> b.getValue() - a.getValue())
                .limit(15)
                .forEach(e -> System.out.println("  " + e.getValue() + "  " + e.getKey()));
    }
}
