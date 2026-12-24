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

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R92-5 debug: print the IR for the CWE-369
 * goodG2B virtual-dispatch family to see how
 * `baseObject.action(data)` is lowered.
 */
class R92VtableDebugTest {

    @Test
    void dump369_goodG2B_81() {
        String src = """
                namespace CWE369_Divide_by_Zero__float_connect_socket_81 {
                    class base {
                    public:
                        virtual void action(int data) const {}
                    };
                    class goodG2B : public base {
                    public:
                        void action(int data) const {
                            int r = 100 / data;
                        }
                    };
                    void goodG2B() {
                        int data = 7;
                        const base& ref = goodG2B();
                        ref.action(data);
                    }
                }
                int main() { CWE369_Divide_by_Zero__float_connect_socket_81::goodG2B(); return 0; }
                """;
        TacFunction fn = new TacBuilder().build(TacDemo.parse(src)).functions().get(0);
        System.out.println("=== CWE-369 goodG2B 81 IR ===");
        for (TacFunction f : new TacBuilder().build(TacDemo.parse(src)).functions()) {
            System.out.println("--- fn=" + f.name() + " qualified=" + f.qualifiedName() + " ---");
            for (TacBasicBlock b : f.blocks()) {
                System.out.println("  block " + b.label());
                for (TacInstruction ins : b.instructions()) {
                    System.out.println("    " + ins.getClass().getSimpleName() + ": " + ins);
                }
            }
        }
    }
}
