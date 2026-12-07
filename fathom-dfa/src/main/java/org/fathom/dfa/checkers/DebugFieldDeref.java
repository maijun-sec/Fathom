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
package org.fathom.dfa.checkers;

import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.translate.TacBuilder;

/**
 * One-off utility: dump the TAC IR of field-dereference test
 * cases to observe how {@code data->intOne} is lowered.
 */
public class DebugFieldDeref {
    public static void main(String[] args) {
        String[] srcs = {
            "struct S { int x; }; int main() { struct S* p = 0; return p->x; }\n",
            "struct S { int* f; }; void f(struct S* s) { s->f = 0; } int main() { struct S s; f(&s); return *s.f; }\n",
            "struct S { int* f; }; int main() { struct S s; struct S* b = &s; b->f = 0; return *b->f; }\n"
        };
        for (String src : srcs) {
            System.out.println("=== " + src.split("\n")[0] + " ===");
            try {
                var p = new TacBuilder().build(TacDemo.parse(src));
                for (TacFunction fn : p.functions()) {
                    for (var blk : fn.blocks()) {
                        for (TacInstruction ins : blk.instructions()) {
                            System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                        }
                    }
                }
            } catch (Exception e) {
                System.out.println("  parse error: " + e.getMessage());
            }
        }
    }
}
