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
package io.github.maijunsec.fathom.dfa.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

public class InMemoryGlobalTACStoreTest {

    private static io.github.maijunsec.fathom.tac.ir.TacProgram parse(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    @Test
    void registerAndQueryFunction() {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            var prog = parse("int f(int x) { return x + 1; }" + System.lineSeparator());
            var entry = s.register(prog, "test.c");
            assertNotNull(entry);
            assertEquals(1, s.allFunctionIds().size());
            GlobalFunctionId id = new GlobalFunctionId("file:test.c", "f");
            TacFunction fn = s.function(id).orElseThrow();
            assertEquals("f", fn.name());
        }
    }

    @Test
    void deduplicatesSameBody() {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            s.register(parse("int g() { return 0; }" + System.lineSeparator()), "a.c");
            s.register(parse("int g() { return 0; }" + System.lineSeparator()), "b.c");
            assertEquals(1, s.allFunctionIds().size());
        }
    }

    @Test
    void callGraphRecorded() {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            String src = "int callee() { return 0; }" + System.lineSeparator()
                       + "int caller() { return callee(); }" + System.lineSeparator();
            s.register(parse(src), "test.c");
            assertEquals(2, s.callGraph().size());
        }
    }

    @Test
    void differentBodiesAreSeparate() {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            s.register(parse("int h() { return 1; }" + System.lineSeparator()), "a.c");
            s.register(parse("int h() { return 2; }" + System.lineSeparator()), "b.c");
            assertEquals(2, s.allFunctionIds().size());
        }
    }
}