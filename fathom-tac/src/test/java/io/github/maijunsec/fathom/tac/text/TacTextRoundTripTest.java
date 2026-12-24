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
package io.github.maijunsec.fathom.tac.text;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Verifies the {@code .tac} text format round-trip: write → read → compare
 * structure.
 */
class TacTextRoundTripTest {

    @Test
    void roundTripSimpleProgram() throws Exception {
        TacProgram prog = new TacTextBuilder()
                .addFunction("main", fn -> fn
                        .block("entry", b -> b
                                .assign("x", 0, new TacOperand.TacConst(42L, TacType.UNKNOWN))
                                .ret(new TacOperand.TacVar("x", 0, TacType.UNKNOWN))))
                .build();

        Path tmp = Files.createTempFile("tac-rt-", ".tac");
        try {
            new TacTextWriter().write(prog, tmp);
            TacProgram back = TacTextCodec.read(tmp);
            assertEquals(1, back.functions().size());
            TacFunction fn = back.functions().get(0);
            assertEquals("main", fn.name());
            assertNotNull(fn.block("entry"));
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    @Test
    void roundTripBranch() throws Exception {
        TacProgram prog = new TacTextBuilder()
                .addFunction("test", fn -> fn
                        .block("entry", b -> b
                                .branch(new TacOperand.TacConst(1L, TacType.UNKNOWN), "then", "else"))
                        .block("then", b -> b.ret(new TacOperand.TacConst(1L, TacType.UNKNOWN)))
                        .block("else", b -> b.ret(new TacOperand.TacConst(0L, TacType.UNKNOWN)))
                        .block("merge", b -> b.ret()))
                .build();
        Path tmp = Files.createTempFile("tac-rt-", ".tac");
        try {
            new TacTextWriter().write(prog, tmp);
            TacProgram back = TacTextCodec.read(tmp);
            TacFunction fn = back.functions().get(0);
            assertEquals(4, fn.blockCount());
            assertTrue(fn.hasBlock("entry"));
            assertTrue(fn.hasBlock("then"));
            assertTrue(fn.hasBlock("else"));
            assertTrue(fn.hasBlock("merge"));
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}