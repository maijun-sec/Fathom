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
 * R375: dump the relevant TAC for the actual Juliet
 * CWE-126 char_alloca_loop_01 GOOD case so we can see
 * what destLen looks like and what the Branch condition
 * is. R373 fix targets the `i < destLen` pattern; if the
 * Branch has destLen_2 (different version) vs destLen_1
 * (from strlen), the chain won't connect.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

class R375Cwe126LoopBranchDumpTest {

    @Test
    void dumpJulietCwe126LoopBranches() throws Exception {
        Path src = Path.of("src/test/resources/juliet_cwe126_char_alloca_loop_01.c");
        if (!Files.exists(src)) {
            System.out.println("[R375] source file missing");
            return;
        }
        String code = Files.readString(src);
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(code)), "test.c");
        GlobalTACStore store = s;

        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(OutOfBoundsChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();

        // Walk every function, find goodG2B, dump every Block
        // and its Branch / Call-with-strlen.
        for (var fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            String name = fn.name();
            if (name == null || !name.contains("goodG2B")) continue;
            System.out.println("[R375] fn=" + name);
            for (TacBasicBlock block : fn.blocks()) {
                List<TacInstruction> insList = block.instructions();
                System.out.println("  --- block " + block.label() + " ---");
                for (TacInstruction ins : insList) {
                    String s2 = ins.toString();
                    boolean relevant = s2.contains("destLen")
                            || s2.contains("strlen")
                            || s2.contains("Branch")
                            || s2.contains("ArrayStore")
                            || s2.contains("ArrayLoad")
                            || s2.contains("Goto");
                    if (relevant) System.out.println("    " + s2);
                }
            }
        }
    }
}
