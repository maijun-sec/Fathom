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
package io.github.maijunsec.fathom.tac.ir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Smoke tests for {@link TargetConfig} and {@link TypeMapper}.
 */
class TargetConfigTest {

    @Test
    void x86_64LinuxDefaults() {
        TargetConfig t = TargetConfig.X86_64_LINUX;
        assertEquals(8, t.pointerSizeBytes());
        assertEquals(4, t.sizeOf(TacType.PrimitiveKind.INT));
        assertEquals(8, t.sizeOf(TacType.PrimitiveKind.LONG));
        assertEquals(4, t.sizeOf(TacType.PrimitiveKind.WCHAR));
        assertEquals(2, t.sizeOf(TacType.PrimitiveKind.CHAR16));
        assertEquals(4, t.sizeOf(TacType.PrimitiveKind.CHAR32));
        assertEquals(16, t.sizeOf(TacType.PrimitiveKind.INT128));
    }

    @Test
    void customBuilder() {
        TargetConfig dsp = TargetConfig.builder("dsp16")
                .pointerSize(2)
                .put(TacType.PrimitiveKind.INT, 2)
                .put(TacType.PrimitiveKind.LONG, 4)
                .build();
        assertEquals(2, dsp.sizeOf(TacType.PrimitiveKind.INT));
        assertEquals(4, dsp.sizeOf(TacType.PrimitiveKind.LONG));
        assertEquals(0, dsp.sizeOf(TacType.PrimitiveKind.DOUBLE));
    }

    @Test
    void typeMapperInt() {
        TypeMapper m = new TypeMapper();
        TacType t = m.fromCDTType(null);
        assertEquals(TacType.UNKNOWN, t);
    }
}