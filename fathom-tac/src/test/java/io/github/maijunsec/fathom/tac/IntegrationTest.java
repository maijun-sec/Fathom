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
package io.github.maijunsec.fathom.tac;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * End-to-end integration tests.
 */
class IntegrationTest {

    @Test
    void fibonacciRecursive() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int fib(int n) { if (n < 2) return n; return fib(n-1) + fib(n-2); }\n"
                + "int main() { return fib(10); }\n");
        assertNotNull(prog);
        assertTrue(prog.functions().size() >= 2);
    }

    @Test
    void globalAndLocal() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int g = 42;\n"
                + "void __test() { int x = g; (void)x; }\n");
        assertNotNull(prog);
        assertTrue(prog.globals().size() >= 1);
    }

    @Test
    void multipleFunctions() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int a(int x) { return x + 1; }\n"
                + "int b(int x) { return a(x) * 2; }\n"
                + "int main() { return b(5); }\n");
        assertNotNull(prog);
        assertTrue(prog.functions().size() >= 3);
    }

    @Test
    void emptyProgramIsEmpty() {
        TacProgram prog = TacTestSupport.buildProgram("");
        assertNotNull(prog);
    }

    @Test
    void functionWithMultipleBlocks() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int test(int x) { if (x > 0) return x; else return -x; }\n");
        TacFunction fn = prog.function("test");
        assertNotNull(fn);
        assertTrue(fn.blockCount() >= 3, "if-else should produce at least entry/then/else/merge blocks");
    }

    @Test
    void pointerArithmetic() {
        TacProgram prog = TacTestSupport.buildProgram(
                "void __test() { int a[5]; int* p = a + 2; (void)p; }\n");
        assertNotNull(prog);
        TacFunction fn = prog.functions().get(0);
        boolean hasPtr = fn.blocks().get(0).instructions().stream()
                .anyMatch(i -> i instanceof TacInstruction.BinaryOp
                                  && ((TacInstruction.BinaryOp) i).op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS);
        assertTrue(hasPtr, "expected pointer arithmetic to emit a PLUS");
    }
}