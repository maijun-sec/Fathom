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

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;

class Cwe134R37LeakDebugTest {
    @Test
    void dumpCwe134WithFacts() {
        String src = "void printLine(char *s) {}\n"
                   + "void bad() {\n"
                   + "    char * data;\n"
                   + "    char dataBuffer[100] = \"\";\n"
                   + "    data = dataBuffer;\n"
                   + "    if (1) {\n"
                   + "        data = \"hello\";\n"
                   + "    } else {\n"
                   + "        printLine(data);\n"
                   + "    }\n"
                   + "    fprintf(stdout, data);\n"
                   + "}\n";
        TacFunction fn = new TacBuilder().build(TacDemo.parse(src)).functions().get(1);
        for (TacBasicBlock b : fn.blocks()) {
            System.out.println("--- block " + b.label() + " ---");
            System.out.println("  preds: " + b.predecessors());
            for (var ins : b.instructions()) {
                System.out.println("  " + ins);
            }
        }
        ConstantFacts facts = ConstantFacts.of(fn);
        System.out.println("=== facts ===");
        for (var e : facts.facts().entrySet()) {
            System.out.println("  " + e.getKey() + " => " + e.getValue());
        }
    }
}
