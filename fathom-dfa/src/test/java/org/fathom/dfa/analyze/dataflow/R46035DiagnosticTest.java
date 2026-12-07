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
package org.fathom.dfa.analyze.dataflow;

import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R46035DiagnosticTest {
    @Test
    void diagnostic() throws Exception {
        String src = ""
                + "#include <stdlib.h>\n"
                + "void test() {\n"
                + "    char *p = (char *)malloc(40);\n"
                + "    p[15] = 1;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().isEmpty() && !fn.name().startsWith("_")) {
                System.out.println("=== function: " + fn.name() + " ===");
                for (TacBasicBlock block : fn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        System.out.println("  " + ins);
                    }
                }
                BufferSizeSummary s = BufferSizeComputer.compute(fn);
                System.out.println("  sizes: " + s);
            }
        }
    }
}
