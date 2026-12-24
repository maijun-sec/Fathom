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

class FieldSensitivityConfigTest {

    @Test
    void defaultIsNotFieldSensitive() {
        FieldSensitivityConfig c = FieldSensitivityConfig.DEFAULT;
        assertEquals(0, c.fieldDepthLimit());
        assertFalse(c.isFieldSensitive());
    }

    @Test
    void builderCanSetDepth() {
        FieldSensitivityConfig c = FieldSensitivityConfig.builder()
                .fieldDepthLimit(3).build();
        assertEquals(3, c.fieldDepthLimit());
        assertTrue(c.isFieldSensitive());
    }

    @Test
    void depthMustBeNonNegative() {
        assertThrows(IllegalArgumentException.class,
                () -> FieldSensitivityConfig.builder().fieldDepthLimit(-1).build());
    }

    @Test
    void depthExceedingMaxRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> FieldSensitivityConfig.builder()
                        .fieldDepthLimit(AccessPath.MAX_DEPTH + 1).build());
    }

    @Test
    void equalsAndHashCode() {
        FieldSensitivityConfig a = FieldSensitivityConfig.builder().fieldDepthLimit(2).build();
        FieldSensitivityConfig b = FieldSensitivityConfig.builder().fieldDepthLimit(2).build();
        FieldSensitivityConfig c = FieldSensitivityConfig.builder().fieldDepthLimit(3).build();
        assertEquals(a, b);
        assertNotEquals(a, c);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    void toStringIncludesAllFields() {
        FieldSensitivityConfig c = FieldSensitivityConfig.builder()
                .fieldDepthLimit(2)
                .fieldSensitiveNullCheck(true)
                .fieldSensitiveOverflow(false)
                .build();
        String s = c.toString();
        assertTrue(s.contains("depth=2"));
        assertTrue(s.contains("null=true"));
        assertTrue(s.contains("overflow=false"));
    }
}
