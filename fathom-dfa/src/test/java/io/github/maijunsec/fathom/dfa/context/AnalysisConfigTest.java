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
package io.github.maijunsec.fathom.dfa.context;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class AnalysisConfigTest {

    @Test
    void defaultIsContextInsensitive() {
        AnalysisConfig c = AnalysisConfig.DEFAULT;
        assertEquals(0, c.k());
        assertFalse(c.isContextSensitive());
    }

    @Test
    void builderCanSetK1() {
        AnalysisConfig c = AnalysisConfig.builder().k(1).build();
        assertEquals(1, c.k());
        assertTrue(c.isContextSensitive());
    }

    @Test
    void builderCanSetK2() {
        AnalysisConfig c = AnalysisConfig.builder().k(2).build();
        assertEquals(2, c.k());
    }

    @Test
    void builderCanSetK3() {
        AnalysisConfig c = AnalysisConfig.builder().k(3).build();
        assertEquals(3, c.k());
    }

    @Test
    void kMustBeNonNegative() {
        assertThrows(IllegalArgumentException.class,
                () -> AnalysisConfig.builder().k(-1).build());
    }

    @Test
    void kExceedingMaxDepthRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> AnalysisConfig.builder().k(100).build());
    }

    @Test
    void sensitivityEnumProvidesK() {
        assertEquals(0, AnalysisConfig.Sensitivity.CONTEXT_INSENSITIVE.k);
        assertEquals(1, AnalysisConfig.Sensitivity.CALL_STRING_1.k);
        assertEquals(2, AnalysisConfig.Sensitivity.CALL_STRING_2.k);
        assertEquals(3, AnalysisConfig.Sensitivity.CALL_STRING_3.k);
    }

    @Test
    void sensitivityOfKMapsCorrectly() {
        assertEquals(AnalysisConfig.Sensitivity.CONTEXT_INSENSITIVE,
                AnalysisConfig.Sensitivity.ofK(0));
        assertEquals(AnalysisConfig.Sensitivity.CALL_STRING_1,
                AnalysisConfig.Sensitivity.ofK(1));
        assertEquals(AnalysisConfig.Sensitivity.CALL_STRING_3,
                AnalysisConfig.Sensitivity.ofK(3));
        assertThrows(IllegalArgumentException.class,
                () -> AnalysisConfig.Sensitivity.ofK(7));
    }

    @Test
    void builderFromSensitivity() {
        AnalysisConfig c = AnalysisConfig.builder()
                .sensitivity(AnalysisConfig.Sensitivity.CALL_STRING_2)
                .build();
        assertEquals(2, c.k());
    }

    @Test
    void equalsAndHashCode() {
        AnalysisConfig a = AnalysisConfig.builder().k(1).build();
        AnalysisConfig b = AnalysisConfig.builder().k(1).build();
        AnalysisConfig c = AnalysisConfig.builder().k(2).build();
        assertEquals(a, b);
        assertNotEquals(a, c);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    void toStringIncludesAllFields() {
        AnalysisConfig c = AnalysisConfig.builder()
                .k(2)
                .maxCloningPerFunction(64)
                .contextSensitiveTaint(true)
                .contextSensitiveAlias(false)
                .build();
        String s = c.toString();
        assertTrue(s.contains("k=2"));
        assertTrue(s.contains("maxCloning=64"));
    }
}
