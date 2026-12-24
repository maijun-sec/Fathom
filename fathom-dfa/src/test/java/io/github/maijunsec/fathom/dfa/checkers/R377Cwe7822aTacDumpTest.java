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
 * R377: dump the TAC for a Juliet CWE-78 _22a test
 * to see what the bad() function looks like in IR.
 * The _22a pattern is cross-TU wrapper (badSource
 * defined in 22b), so we use INCLUDEMAIN by
 * concatenating 22a + 22b.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

class R377Cwe7822aTacDumpTest {

    @Test
    void dumpCwe7822aTac() throws Exception {
        Path a = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE78_OS_Command_Injection/s01/CWE78_OS_Command_Injection__char_connect_socket_execlp_22a.c");
        Path b = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE78_OS_Command_Injection/s01/CWE78_OS_Command_Injection__char_connect_socket_execlp_22b.c");
        if (!Files.exists(a) || !Files.exists(b)) {
            System.out.println("[R377] source file missing");
            return;
        }
        // Concatenate 22a + 22b so we have both bad() and badSource() in scope.
        String code = Files.readString(a) + "\n" + Files.readString(b);
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(code)), "test.c");
        GlobalTACStore store = s;

        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();

        // Walk bad() function. Dump every Call.
        for (var fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            String n = fn.name();
            if (n == null || !n.endsWith("_bad") && !n.endsWith("_badSource")) continue;
            System.out.println("[R377] fn=" + n + " blocks=" + fn.blocks().size());
            for (TacBasicBlock block : fn.blocks()) {
                List<TacInstruction> insList = block.instructions();
                for (TacInstruction ins : insList) {
                    String s2 = ins.toString();
                    if (s2.contains("Call") || s2.contains("call") || s2.contains("badSource")
                            || s2.contains("execlp") || s2.contains("Global")) {
                        System.out.println("    " + s2);
                    }
                }
            }
        }
        int findings = 0;
        for (var f : reporter.findings()) {
            findings++;
            System.out.println("[R377] finding: " + f.ruleId() + " " + f.message());
        }
        System.out.println("[R377] total findings: " + findings);
    }
}
