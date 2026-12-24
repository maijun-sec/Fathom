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
package io.github.maijunsec.fathom.rules.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.rules.RuleFamily;

/**
 * Unit tests for the {@link MisraCpp2023Families} loader
 * and the family file shipped under
 * {@code /misra-cpp-2023/misra-cpp-2023-rules.properties}.
 */
class MisraCpp2023FamiliesTest {

    @Test
    void loadsAllExpectedFamilies() {
        // 16 misra.* families (14 general ones + the two the
        // precondition rule of MISRA Directive 0.3.2 uses) + 2
        // taint.* families declared in the file.
        assertEquals(18, MisraCpp2023Families.size(),
                "expected 18 families, got " + MisraCpp2023Families.size());
    }

    @Test
    void shortIntTypesFamilyIsPopulated() {
        Set<String> members = MisraCpp2023Families.members("misra.short-int-types");
        assertNotNull(members);
        assertTrue(members.contains("short"),
                "missing 'short', got: " + members);
        assertTrue(members.contains("signed short"));
        assertTrue(members.contains("short int"));
        assertTrue(members.contains("unsigned short int"));
    }

    @Test
    void dynamicMemoryFamilyIsPopulated() {
        Set<String> members = MisraCpp2023Families.members("misra.dynamic-memory");
        assertNotNull(members);
        assertTrue(members.contains("malloc"));
        assertTrue(members.contains("calloc"));
        assertTrue(members.contains("realloc"));
        assertTrue(members.contains("free"));
    }

    @Test
    void unknownFamilyReturnsEmpty() {
        Set<String> members = MisraCpp2023Families.members("does.not.exist");
        assertNotNull(members);
        assertTrue(members.isEmpty());
        assertFalse(MisraCpp2023Families.isKnown("does.not.exist"));
    }

    @Test
    void knownFamilyCheck() {
        assertTrue(MisraCpp2023Families.isKnown("misra.compiler-extensions"));
        assertTrue(MisraCpp2023Families.isKnown("misra.cstring-functions"));
        assertTrue(MisraCpp2023Families.isKnown("misra.terminating-functions"));
    }

    @Test
    void allReturnsStableMap() {
        // Caching: second call returns the same instance.
        var first = MisraCpp2023Families.all();
        var second = MisraCpp2023Families.all();
        assertEquals(first, second);
        for (var entry : first.entrySet()) {
            assertNotNull(entry.getValue());
            assertEquals(entry.getKey(), entry.getValue().name());
        }
    }

    @Test
    void familyWrapperIsExposed() {
        RuleFamily f = MisraCpp2023Families.all().get("misra.cstring-functions");
        assertNotNull(f);
        // strcpy / strcat / strlen etc. should all be present.
        assertTrue(f.members().contains("strcpy"));
        assertTrue(f.members().contains("strlen"));
    }
}
